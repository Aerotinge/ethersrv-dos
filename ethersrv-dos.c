/*
 * ethersrv-dos.c - EtherDFS server for 32-bit protected-mode DOS (OpenWatcom)
 *
 * Ported from ethersrv-linux.c (Copyright (C) 2017, 2018 Mateusz Viste)
 * http://etherdfs.sourceforge.net
 *
 * Distributed under the terms of the MIT License.
 */

#include <conio.h>
#include <dos.h>
#include <errno.h>
#include <i86.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "debug.h"
#include "fs-dos.h"
#include "pktdrv.h"

/* program version */
#define PVER "20180203-dos"

/* protocol version (single byte, must be in sync with etherdfs) */
#define PROTOVER 2

/* x86 is natively little-endian */
#define htole16(x) ((uint16_t)(x))
#define le16toh(x) ((uint16_t)(x))
#define htole32(x) ((uint32_t)(x))
#define le32toh(x) ((uint32_t)(x))

static uint16_t swap16(uint16_t v) {
  return (uint16_t)((v >> 8) | (v << 8));
}

/* answer cache - last answers sent to clients for retransmission recovery */
#define ANSWCACHESZ 16
static struct struct_answcache {
  unsigned char frame[1520];
  time_t timestamp;
  unsigned short len;
} answcache[ANSWCACHESZ];

enum AL_SUBFUNCTIONS {
  AL_INSTALLCHK = 0x00,
  AL_RMDIR      = 0x01,
  AL_MKDIR      = 0x03,
  AL_CHDIR      = 0x05,
  AL_CLSFIL     = 0x06,
  AL_CMMTFIL    = 0x07,
  AL_READFIL    = 0x08,
  AL_WRITEFIL   = 0x09,
  AL_LOCKFIL    = 0x0A,
  AL_UNLOCKFIL  = 0x0B,
  AL_DISKSPACE  = 0x0C,
  AL_SETATTR    = 0x0E,
  AL_GETATTR    = 0x0F,
  AL_RENAME     = 0x11,
  AL_DELETE     = 0x13,
  AL_OPEN       = 0x16,
  AL_CREATE     = 0x17,
  AL_FINDFIRST  = 0x1B,
  AL_FINDNEXT   = 0x1C,
  AL_SKFMEND    = 0x21,
  AL_UNKNOWN_2D = 0x2D,
  AL_SPOPNFIL   = 0x2E,
  AL_UNKNOWN    = 0xFF
};

static unsigned char drivesfat[26];
static sig_atomic_t volatile terminationflag = 0;

static void sigcatcher(int sig) {
  switch (sig) {
    case SIGTERM:
    case SIGINT:
      terminationflag = 1;
      break;
    default:
      break;
  }
}

/* Critical error (INT 24h) handler: fail immediately instead of hanging at
 * "Abort, Retry, Fail?" prompt on the server console. */
static int __far dos_harderr_handler(unsigned deverr, unsigned errcode, unsigned __far *devhdr) {
  (void)deverr;
  (void)errcode;
  (void)devhdr;
  return _HARDERR_FAIL;
}

static void cleanup_all(void) {
  pkt_shutdown();
  fs_shutdown();
}

/* Yield CPU time slice in DPMI / multitaskers / VMs (INT 2Fh AX=1680h) */
static void dos_idle_yield(void) {
  union REGS r;
  memset(&r, 0, sizeof(r));
  r.w.ax = 0x1680;
  int386(0x2F, &r, &r);
}

#if DEBUG > 0
static char *pfcb(const char *s) {
  static char r[12] = "FILENAMEEXT";
  memcpy(r, s, 11);
  r[11] = '\0';
  return r;
}

static void dumpframe(const unsigned char *frame, int len) {
  int i, b, lines;
  const int LINEWIDTH = 16;
  lines = (len + LINEWIDTH - 1) / LINEWIDTH;
  for (i = 0; i < lines; i++) {
    for (b = 0; b < LINEWIDTH; b++) {
      int offset = (i * LINEWIDTH) + b;
      if (b == LINEWIDTH / 2) printf(" ");
      if (offset < len) printf(" %02X", frame[offset]);
      else printf("   ");
    }
    printf(" | ");
    for (b = 0; b < LINEWIDTH; b++) {
      int offset = (i * LINEWIDTH) + b;
      if (b == LINEWIDTH / 2) printf(" ");
      if (offset >= len) { printf(" "); continue; }
      if (frame[offset] >= ' ' && frame[offset] <= '~') printf("%c", frame[offset]);
      else printf(".");
    }
    printf("\n");
  }
}
#endif

static struct struct_answcache *findcacheentry(const unsigned char *clientmac) {
  int i, oldest = 0;
  for (i = 0; i < ANSWCACHESZ; i++) {
    if (memcmp(answcache[i].frame, clientmac, 6) == 0) {
      return &(answcache[i]);
    }
    if (answcache[i].timestamp < answcache[oldest].timestamp) oldest = i;
  }
  return &(answcache[oldest]);
}

/* Safely build a normalized DOS path from `root` + raw client `rel` slice. */
static void build_dos_path(char *out, size_t outsz, const char *root,
                           const unsigned char *rel, int rellen) {
  char relbuf[512];
  int n = rellen;
  if (n >= 2 && rel[1] == ':') {
    rel += 2;
    n -= 2;
  }
  if (n < 0) n = 0;
  if ((size_t)n >= sizeof(relbuf)) n = (int)(sizeof(relbuf) - 1);
  memcpy(relbuf, rel, (size_t)n);
  relbuf[n] = '\0';
  fs_join_path(out, outsz, root, relbuf);
}

/* Explode client search/open path into normalized directory + 8.3 filename/mask. */
static void split_dos_path(char *dir_out, size_t dir_outsz,
                           char *file_out, size_t file_outsz,
                           const char *root,
                           const unsigned char *src, int srclen) {
  char tmp[512];
  int i, lastsep = -1;
  const char *p;

  if (srclen < 0) srclen = 0;
  if ((size_t)srclen >= sizeof(tmp)) srclen = (int)(sizeof(tmp) - 1);
  memcpy(tmp, src, (size_t)srclen);
  tmp[srclen] = '\0';

  p = tmp;
  if (srclen >= 2 && p[1] == ':') {
    p += 2;
  }
  for (i = 0; p[i] != '\0'; i++) {
    if (p[i] == '\\' || p[i] == '/') lastsep = i;
  }

  if (lastsep >= 0) {
    char reldir[512];
    int dlen = lastsep;
    if ((size_t)dlen >= sizeof(reldir)) dlen = (int)(sizeof(reldir) - 1);
    memcpy(reldir, p, (size_t)dlen);
    reldir[dlen] = '\0';
    fs_join_path(dir_out, dir_outsz, root, reldir);
    p += lastsep + 1;
  } else {
    fs_join_path(dir_out, dir_outsz, root, "");
  }

  strncpy(file_out, p, file_outsz - 1);
  file_out[file_outsz - 1] = '\0';
}

static void write_u32_le(unsigned char *dst, unsigned long v) {
  dst[0] = (unsigned char)(v & 0xff);
  dst[1] = (unsigned char)((v >> 8) & 0xff);
  dst[2] = (unsigned char)((v >> 16) & 0xff);
  dst[3] = (unsigned char)((v >> 24) & 0xff);
}

static int process(struct struct_answcache *answer, unsigned char *reqbuff,
                   int reqbufflen, const unsigned char *mymac, char **rootarray) {
  int query, reqdrv;
  int reslen = 0;
  uint16_t *ax;
  unsigned char *answ;
  uint16_t *wreqbuff;
  uint16_t *wansw;
  char *root;

  answ = answer->frame;
  if (reqbufflen < 60) return -1;

  if (answ[57] == reqbuff[57] && memcmp(answ, reqbuff + 6, 6) == 0 && answer->len > 0) {
    return answer->len;
  }

  memcpy(answ, reqbuff, 60);
  memcpy(answ, answ + 6, 6);
  memcpy(answ + 6, mymac, 6);

  ax = (uint16_t *)answ + 29;
  reqdrv = reqbuff[58] & 31;
  query = reqbuff[59];
  reqbuff += 60;
  answ += 60;
  reqbufflen -= 60;
  reslen = 0;
  wansw = (uint16_t *)answ;
  wreqbuff = (uint16_t *)reqbuff;

  if (reqdrv < 2 || reqdrv > 25) {
    fprintf(stderr, "invalid drive value: 0x%02Xh\n", reqdrv);
    return -3;
  }
  root = rootarray[reqdrv];
  if (root == NULL) {
    fprintf(stderr, "unknown drive: %c: (%02Xh)\n", 'A' + reqdrv, reqdrv);
    return -3;
  }

  *ax = 0;
  DBG("Got query: %02Xh [%02X %02X %02X %02X]\n", query, reqbuff[0], reqbuff[1], reqbuff[2], reqbuff[3]);

  if (query == AL_DISKSPACE) {
    unsigned long long diskspace, freespace;
    const unsigned long long cap2g = (2ULL * 1024ULL * 1024ULL * 1024ULL) - 1ULL;
    diskspace = diskinfo(root, &freespace);
    if (diskspace > cap2g) diskspace = cap2g;
    if (freespace > cap2g) freespace = cap2g;
    *ax = 1;
    wansw[1] = htole16(32768);
    diskspace >>= 15;
    freespace >>= 15;
    wansw[0] = htole16((uint16_t)diskspace);
    wansw[2] = htole16((uint16_t)freespace);
    reslen += 6;
  } else if (query == AL_READFIL && reqbufflen == 8) {
    uint16_t len, fileid;
    uint32_t offset;
    long readlen;
    offset = le32toh(((uint32_t *)reqbuff)[0]);
    fileid = le16toh(wreqbuff[2]);
    len = le16toh(wreqbuff[3]);
    readlen = readfile(answ, fileid, offset, len);
    if (readlen < 0) {
      *ax = 5;
    } else {
      reslen += (int)readlen;
    }
  } else if (query == AL_WRITEFIL && reqbufflen >= 6) {
    uint16_t fileid;
    uint32_t offset;
    long writelen;
    offset = le32toh(((uint32_t *)reqbuff)[0]);
    fileid = le16toh(wreqbuff[2]);
    writelen = writefile(reqbuff + 6, fileid, offset, (unsigned short)(reqbufflen - 6));
    if (writelen < 0) {
      *ax = 5;
    } else {
      wansw[0] = htole16((uint16_t)writelen);
      reslen += 2;
    }
  } else if (query == AL_LOCKFIL || query == AL_UNLOCKFIL) {
    /* dummy lock/unlock success */
  } else if (query == AL_FINDFIRST) {
    struct fileprops fprops;
    char directory[512];
    unsigned short dirss;
    char filemask[32], filemaskfcb[12];
    unsigned fattr;
    unsigned short fpos = 0;
    int flags = 0;
    fattr = reqbuff[0];
    split_dos_path(directory, sizeof(directory), filemask, sizeof(filemask),
                   root, reqbuff + 1, reqbufflen - 1);
    filename2fcb(filemaskfcb, filemask);
    DBG("FindFirst in '%s' mask '%s'\n", directory, filemask);
    if (stricmp(root, directory) == 0) flags |= FFILE_ISROOT;
    if (drivesfat[reqdrv] != 0) flags |= FFILE_ISFAT;
    dirss = getitemss(directory);
    if (dirss == 0xFFFFu || findfile(&fprops, dirss, filemaskfcb, (unsigned char)fattr, &fpos, flags) != 0) {
      *ax = 0x12;
    } else {
      answ[0] = fprops.fattr;
      memcpy(answ + 1, fprops.fcbname, 11);
      write_u32_le(answ + 12, fprops.ftime);
      write_u32_le(answ + 16, fprops.fsize);
      wansw[10] = htole16(dirss);
      wansw[11] = htole16(fpos);
      reslen = 24;
    }
  } else if (query == AL_FINDNEXT) {
    unsigned short fpos;
    struct fileprops fprops;
    char *fcbmask;
    unsigned char fattr;
    unsigned short dirss;
    int flags = 0;
    const char *diritem;
    dirss = le16toh(wreqbuff[0]);
    fpos = le16toh(wreqbuff[1]);
    fattr = reqbuff[4];
    fcbmask = (char *)reqbuff + 5;
    diritem = sstoitem(dirss);
    if (diritem != NULL && stricmp(root, diritem) == 0) flags |= FFILE_ISROOT;
    if (drivesfat[reqdrv] != 0) flags |= FFILE_ISFAT;
    if (diritem == NULL || findfile(&fprops, dirss, fcbmask, fattr, &fpos, flags) != 0) {
      *ax = 0x12;
    } else {
      answ[0] = fprops.fattr;
      memcpy(answ + 1, fprops.fcbname, 11);
      write_u32_le(answ + 12, fprops.ftime);
      write_u32_le(answ + 16, fprops.fsize);
      wansw[10] = htole16(dirss);
      wansw[11] = htole16(fpos);
      reslen = 24;
    }
  } else if (query == AL_MKDIR || query == AL_RMDIR) {
    char directory[512];
    build_dos_path(directory, sizeof(directory), root, reqbuff, reqbufflen);
    if (query == AL_MKDIR) {
      if (makedir(directory) != 0) *ax = 29;
    } else {
      if (remdir(directory) != 0) *ax = 29;
    }
  } else if (query == AL_CHDIR) {
    char directory[512];
    build_dos_path(directory, sizeof(directory), root, reqbuff, reqbufflen);
    if (changedir(directory) != 0) *ax = 3;
  } else if (query == AL_CLSFIL) {
    if (reqbufflen >= 2) {
      closefile(le16toh(wreqbuff[0]));
    }
    *ax = 0;
  } else if (query == AL_SETATTR && reqbufflen > 1) {
    char fname[512];
    unsigned char fattr = reqbuff[0];
    build_dos_path(fname, sizeof(fname), root, reqbuff + 1, reqbufflen - 1);
    if (drivesfat[reqdrv] != 0) {
      if (setitemattr(fname, fattr) != 0) *ax = 2;
    }
  } else if (query == AL_GETATTR && reqbufflen > 0) {
    char fname[512];
    struct fileprops fprops;
    build_dos_path(fname, sizeof(fname), root, reqbuff, reqbufflen);
    if (getitemattr(fname, &fprops, drivesfat[reqdrv]) == 0xFF) {
      *ax = 2;
    } else {
      write_u32_le(answ + reslen, fprops.ftime); reslen += 4;
      write_u32_le(answ + reslen, fprops.fsize); reslen += 4;
      answ[reslen++] = fprops.fattr;
    }
  } else if (query == AL_RENAME && reqbufflen > 2) {
    char fn1[512], fn2[512];
    int fn1len = reqbuff[0];
    int fn2len = reqbufflen - (1 + fn1len);
    if (fn2len > 0 && reqbufflen > fn1len) {
      build_dos_path(fn1, sizeof(fn1), root, reqbuff + 1, fn1len);
      build_dos_path(fn2, sizeof(fn2), root, reqbuff + 1 + fn1len, fn2len);
      if (getitemattr(fn2, NULL, 0) != 0xFF) {
        *ax = 5;
      } else if (renfile(fn1, fn2) != 0) {
        *ax = 5;
      }
    } else {
      *ax = 2;
    }
  } else if (query == AL_DELETE) {
    char fullpathname[512];
    int delres;
    build_dos_path(fullpathname, sizeof(fullpathname), root, reqbuff, reqbufflen);
    delres = delfiles(fullpathname);
    if (delres == -2) {
      *ax = 5; /* access denied (read-only) */
    } else if (delres < 0) {
      *ax = 2; /* file not found */
    }
  } else if ((query == AL_OPEN || query == AL_CREATE || query == AL_SPOPNFIL) && reqbufflen >= 6) {
    struct fileprops fprops;
    char directory[512];
    char fname[32];
    char fullpathname[512];
    int fileres;
    unsigned short stackattr, actioncode, spopen_openmode, spopres = 0;
    unsigned char resopenmode = 0;
    unsigned short fileid = 0xFFFFu;

    stackattr = le16toh(wreqbuff[0]);
    actioncode = le16toh(wreqbuff[1]);
    spopen_openmode = le16toh(wreqbuff[2]);

    build_dos_path(fullpathname, sizeof(fullpathname), root, reqbuff + 6, reqbufflen - 6);
    split_dos_path(directory, sizeof(directory), fname, sizeof(fname),
                   root, reqbuff + 6, reqbufflen - 6);

    if (changedir(directory) != 0) {
      *ax = 3; /* path not found */
    } else {
      if (query == AL_CREATE) {
        fileres = createfile(&fprops, directory, fname, (unsigned char)(stackattr & 0xff),
                             drivesfat[reqdrv], &fileid);
        resopenmode = 2;
      } else if (query == AL_SPOPNFIL) {
        int attr = getitemattr(fullpathname, &fprops, drivesfat[reqdrv]);
        resopenmode = (unsigned char)(spopen_openmode & 0x7f);
        if (attr == 0xff) {
          if ((actioncode & 0xf0) == 16) {
            fileres = createfile(&fprops, directory, fname, (unsigned char)(stackattr & 0xff),
                                 drivesfat[reqdrv], &fileid);
            if (fileres == 0) spopres = 2;
          } else {
            fileres = 1;
          }
        } else if ((attr & (FAT_VOL | FAT_DIR)) != 0) {
          fileres = 1;
        } else {
          if ((actioncode & 0x0f) == 1) {
            fileres = 0;
            spopres = 1;
          } else if ((actioncode & 0x0f) == 2) {
            fileres = createfile(&fprops, directory, fname, (unsigned char)(stackattr & 0xff),
                                 drivesfat[reqdrv], &fileid);
            if (fileres == 0) spopres = 3;
          } else {
            fileres = 1;
          }
        }
      } else {
        int attr = getitemattr(fullpathname, &fprops, drivesfat[reqdrv]);
        resopenmode = (unsigned char)(stackattr & 0xff);
        if (attr != 0xff && (attr & (FAT_VOL | FAT_DIR)) == 0) {
          fileres = 0;
        } else {
          fileres = 1;
        }
      }

      if (fileres != 0) {
        *ax = 2;
      } else {
        if (fileid == 0xFFFFu) fileid = getitemss(fullpathname);
        if (fileid == 0xFFFFu) return -1;
        answ[reslen++] = fprops.fattr;
        memcpy(answ + reslen, fprops.fcbname, 11);
        reslen += 11;
        write_u32_le(answ + reslen, fprops.ftime); reslen += 4;
        write_u32_le(answ + reslen, fprops.fsize); reslen += 4;
        answ[reslen++] = (unsigned char)(fileid & 0xff);
        answ[reslen++] = (unsigned char)(fileid >> 8);
        answ[reslen++] = (unsigned char)(spopres & 0xff);
        answ[reslen++] = (unsigned char)(spopres >> 8);
        answ[reslen++] = resopenmode;
      }
    }
  } else if (query == AL_SKFMEND && reqbufflen == 6) {
    int32_t offs = (int32_t)le32toh(((uint32_t *)reqbuff)[0]);
    long fsize;
    unsigned short fss = le16toh(((uint16_t *)reqbuff)[2]);
    if (offs > 0) offs = 0;
    fsize = getfopsize(fss);
    if (fsize < 0) {
      *ax = 2;
    } else {
      offs += fsize;
      if (offs < 0) offs = 0;
      ((uint32_t *)answ)[0] = htole32((uint32_t)offs);
      reslen = 4;
    }
  } else {
    return -1;
  }

  return reslen + 60;
}

static unsigned short bsdsum(const unsigned char *ptr, unsigned short l) {
  unsigned short res = 0;
  for (; l > 0; l--) {
    res = (unsigned short)((res << 15) | (res >> 1));
    res += *ptr;
    ptr++;
  }
  return res;
}

static char *printmac(const unsigned char *b) {
  static char macbuf[18];
  sprintf(macbuf, "%02X:%02X:%02X:%02X:%02X:%02X",
          b[0], b[1], b[2], b[3], b[4], b[5]);
  return macbuf;
}

static void help(void) {
  printf("ethersrv-dos version " PVER " | Based on ethersrv-linux by Mateusz Viste\n"
         "http://etherdfs.sourceforge.net\n"
         "\n"
         "usage: ethersrv [options] rootpath1 [rootpath2] ... [rootpathN]\n"
         "\n"
         "Options:\n"
         "  -p <int>  Packet driver interrupt vector (e.g. 0x60; default: auto-scan)\n"
         "  -f        Ignored (kept for script compatibility; DOS always runs foreground)\n"
         "  -h        Display this information\n");
}

static int parse_intno(const char *s) {
  char *endp = NULL;
  long val = strtol(s, &endp, 0);
  if (endp == s || *endp != '\0' || val < 0x20 || val > 0xFF) return -1;
  return (int)val;
}

int main(int argc, char **argv) {
  int i, len, pkt_vec;
  int intno_override = 0;
  int drv_count = 0;
  unsigned char buff[2048];
  unsigned char cksumflag;
  unsigned short edf5framelen;
  unsigned char mymac[6];
  char *root[26];
  struct struct_answcache *cacheptr;

  for (i = 0; i < 26; i++) {
    root[i] = NULL;
    drivesfat[i] = 0;
  }

  for (i = 1; i < argc; i++) {
    const char *arg = argv[i];
    if (arg[0] == '-' || arg[0] == '/') {
      if (strcmp(arg + 1, "h") == 0 || strcmp(arg + 1, "?") == 0) {
        help();
        return 0;
      } else if (strcmp(arg + 1, "f") == 0) {
        /* foreground always */
      } else if (strcmp(arg + 1, "p") == 0) {
        if (i + 1 >= argc) {
          fprintf(stderr, "ERROR: -p requires an interrupt vector (e.g. 0x60)\n");
          return 1;
        }
        intno_override = parse_intno(argv[++i]);
        if (intno_override < 0) {
          fprintf(stderr, "ERROR: invalid interrupt vector '%s'\n", argv[i]);
          return 1;
        }
      } else {
        help();
        return 1;
      }
    } else {
      char tmppath[512];
      if (drv_count >= 24) {
        fprintf(stderr, "ERROR: at most 24 drives (C:..Z:) can be shared\n");
        return 1;
      }
      if (fs_normalize_root(arg, tmppath, sizeof(tmppath)) != 0 || changedir(tmppath) != 0) {
        fprintf(stderr, "ERROR: failed to resolve directory '%s'\n", arg);
        return 1;
      }
      root[drv_count + 2] = strdup(tmppath);
      if (root[drv_count + 2] == NULL) {
        fprintf(stderr, "ERROR: out of memory\n");
        return 1;
      }
      if (isfat(root[drv_count + 2]) == 0) {
        drivesfat[drv_count + 2] = 1;
      } else {
        drivesfat[drv_count + 2] = 0;
        fprintf(stderr, "WARNING: '%s' looks like a remote/non-FAT drive.\n", root[drv_count + 2]);
      }
      drv_count++;
    }
  }

  if (drv_count < 1) {
    help();
    return 1;
  }

  _harderr(dos_harderr_handler);
  atexit(cleanup_all);
  signal(SIGINT, sigcatcher);
  signal(SIGTERM, sigcatcher);

  pkt_vec = pkt_init(intno_override, mymac);
  if (pkt_vec < 0) {
    return 1;
  }

  printf("ethersrv-dos " PVER " listening on Packet Driver INT 0x%02X [%s]\n",
         pkt_vec, printmac(mymac));
  for (i = 2; i < 26; i++) {
    if (root[i] == NULL) break;
    printf("Drive %c: mapped to %s\n", 'A' + i, root[i]);
  }
  printf("Press ESC, Q, or Ctrl+C to stop.\n");

  while (terminationflag == 0) {
    len = pkt_recv(buff, sizeof(buff));
    if (len == 0) {
      if (kbhit()) {
        int ch = getch();
        if (ch == 27 || ch == 'q' || ch == 'Q') {
          terminationflag = 1;
          break;
        }
      }
      dos_idle_yield();
      continue;
    }

    if (len < 60) continue;
    if (memcmp(mymac, buff, 6) != 0 &&
        memcmp("\xff\xff\xff\xff\xff\xff", buff, 6) != 0) {
      continue;
    }
    if (((uint16_t *)buff)[6] != swap16(0xEDF5)) {
      continue;
    }
    if ((buff[56] & 127) != PROTOVER) {
      fprintf(stderr, "Error: unsupported protocol version from %s\n", printmac(buff + 6));
      continue;
    }

    cksumflag = (unsigned char)(buff[56] >> 7);
    edf5framelen = le16toh(((uint16_t *)buff)[26]);
    if (edf5framelen == 0) {
      /* no length field */
    } else if (edf5framelen > (unsigned short)len) {
      fprintf(stderr, "Error: truncated frame from %s\n", printmac(buff + 6));
      continue;
    } else if (edf5framelen < 60) {
      fprintf(stderr, "Error: malformed frame from %s\n", printmac(buff + 6));
      continue;
    } else {
      len = edf5framelen;
    }

#if DEBUG > 0
    DBG("Received frame of %d bytes (cksum = %s)\n", len, cksumflag ? "ENABLED" : "DISABLED");
    dumpframe(buff, len);
#endif

    if (cksumflag != 0) {
      unsigned short cksum_remote, cksum_mine;
      cksum_mine = bsdsum(buff + 56, (unsigned short)(len - 56));
      cksum_remote = le16toh(((uint16_t *)buff)[27]);
      if (cksum_mine != cksum_remote) {
        fprintf(stderr, "CHECKSUM MISMATCH! Computed: 0x%04Xh Received: 0x%04Xh\n",
                cksum_mine, cksum_remote);
        continue;
      }
    }

    cacheptr = findcacheentry(buff + 6);
    len = process(cacheptr, buff, len, mymac, root);
    if (len >= 0) {
      cacheptr->len = (unsigned short)len;
      cacheptr->timestamp = time(NULL);
    } else {
      cacheptr->len = 0;
    }

    if (len > 0) {
      cacheptr->frame[52] = (unsigned char)(len & 0xff);
      cacheptr->frame[53] = (unsigned char)((len >> 8) & 0xff);
      if (cksumflag != 0) {
        unsigned short newcksum = bsdsum(cacheptr->frame + 56, (unsigned short)(len - 56));
        cacheptr->frame[54] = (unsigned char)(newcksum & 0xff);
        cacheptr->frame[55] = (unsigned char)((newcksum >> 8) & 0xff);
        cacheptr->frame[56] |= 128;
      } else {
        cacheptr->frame[54] = 0;
        cacheptr->frame[55] = 0;
        cacheptr->frame[56] &= 127;
      }
#if DEBUG > 0
      DBG("Sending back answer of %d bytes\n", len);
      dumpframe(cacheptr->frame, len);
#endif
      if (pkt_send(cacheptr->frame, len) != 0) {
        fprintf(stderr, "ERROR: pkt_send() failed (len=%d)\n", len);
      }
    }
  }

  printf("\nShutting down (RX drops: %lu)...\n", (unsigned long)pkt_get_dropped());
  for (i = 2; i < 26; i++) free(root[i]);
  return 0;
}
