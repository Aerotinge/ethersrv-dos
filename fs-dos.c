/*
 * fs-dos.c - Native DOS (FAT16/FAT32) filesystem layer for ethersrv
 *
 * Refactored from fs.c (Copyright (C) 2017 Mateusz Viste) for 32-bit
 * protected-mode DOS (OpenWatcom).
 * Distributed under the terms of the MIT License.
 */

#include <ctype.h>
#include <direct.h>
#include <dos.h>
#include <fcntl.h>
#include <i86.h>
#include <share.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "debug.h"
#include "fs-dos.h"
#include "pktdrv.h"

#define FSDB_SIZE        4096u
#define HANDLE_POOL_SIZE 8

struct sdirlist {
  struct fileprops fprops;
  struct sdirlist *next;
};

static struct sfsdb {
  char *name;
  uint32_t hash;
  time_t lastused;
  struct sdirlist *dirlist;
} fsdb[FSDB_SIZE];

struct handle_slot {
  int dos_fd;
  uint16_t fss;
  uint8_t in_use;
  uint8_t writable;
  uint32_t seq;
};

static struct handle_slot handle_pool[HANDLE_POOL_SIZE];
static uint32_t g_lru_seq = 0;

/* FNV-1a case-insensitive hash for fast fsdb lookups on 386 CPUs */
static uint32_t hash_path(const char *s) {
  uint32_t h = 2166136261u;
  while (*s != 0) {
    unsigned char c = (unsigned char)upchar(*s++);
    h ^= c;
    h *= 16777619u;
  }
  return h;
}

static int is_root_drive(const char *p) {
  return (p != NULL &&
          ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) &&
          p[1] == ':' && p[2] == '\\' && p[3] == '\0');
}

static int has_wildcards(const char *p) {
  while (*p != '\0') {
    if (*p == '?' || *p == '*') return 1;
    p++;
  }
  return 0;
}

static void freedirlist(struct sdirlist *d) {
  while (d != NULL) {
    struct sdirlist *victim = d;
    d = d->next;
    free(victim);
  }
}

/* Close any cached DOS handle for cache slot `fss`. */
void closefile(unsigned short fss) {
  int i;
  for (i = 0; i < HANDLE_POOL_SIZE; i++) {
    if (handle_pool[i].in_use && handle_pool[i].fss == fss) {
      _dos_close(handle_pool[i].dos_fd);
      handle_pool[i].in_use = 0;
      handle_pool[i].dos_fd = -1;
    }
  }
}

/* Close any cached DOS handle whose path matches `path` (case-insensitive). */
static void close_handle_by_path(const char *path) {
  int i;
  for (i = 0; i < HANDLE_POOL_SIZE; i++) {
    if (handle_pool[i].in_use) {
      uint16_t fss = handle_pool[i].fss;
      if (fss < FSDB_SIZE && fsdb[fss].name != NULL &&
          stricmp(fsdb[fss].name, path) == 0) {
        _dos_close(handle_pool[i].dos_fd);
        handle_pool[i].in_use = 0;
        handle_pool[i].dos_fd = -1;
      }
    }
  }
}

/* Close all cached handles inside a directory (used before wildcard delete). */
static void close_handles_in_dir(const char *dir) {
  int i;
  size_t dlen = strlen(dir);
  for (i = 0; i < HANDLE_POOL_SIZE; i++) {
    if (handle_pool[i].in_use) {
      uint16_t fss = handle_pool[i].fss;
      if (fss < FSDB_SIZE && fsdb[fss].name != NULL &&
          strnicmp(fsdb[fss].name, dir, dlen) == 0) {
        _dos_close(handle_pool[i].dos_fd);
        handle_pool[i].in_use = 0;
        handle_pool[i].dos_fd = -1;
      }
    }
  }
}

static int alloc_pool_slot(void) {
  int i, oldest = 0;
  for (i = 0; i < HANDLE_POOL_SIZE; i++) {
    if (!handle_pool[i].in_use) return i;
    if (handle_pool[i].seq < handle_pool[oldest].seq) oldest = i;
  }
  _dos_close(handle_pool[oldest].dos_fd);
  handle_pool[oldest].in_use = 0;
  handle_pool[oldest].dos_fd = -1;
  return oldest;
}

static void bind_cached_handle(unsigned short fss, int dos_fd, uint8_t writable) {
  int slot;
  closefile(fss);
  slot = alloc_pool_slot();
  handle_pool[slot].in_use = 1;
  handle_pool[slot].fss = fss;
  handle_pool[slot].dos_fd = dos_fd;
  handle_pool[slot].writable = writable;
  handle_pool[slot].seq = ++g_lru_seq;
}

static int open_dos_raw(const char *path, int writable, int *fd_out) {
  unsigned mode_base = writable ? O_RDWR : O_RDONLY;
  if (_dos_open(path, mode_base | SH_DENYNO, fd_out) == 0) return 0;
  /* Retry without sharing flags in case SHARE.EXE is not loaded */
  if (_dos_open(path, mode_base, fd_out) == 0) return 0;
  return -1;
}

static int get_cached_handle(unsigned short fss, int need_write) {
  int i, fd, slot;
  const char *fname;

  if (fss >= FSDB_SIZE || fsdb[fss].name == NULL) return -1;
  fname = fsdb[fss].name;

  for (i = 0; i < HANDLE_POOL_SIZE; i++) {
    if (handle_pool[i].in_use && handle_pool[i].fss == fss) {
      if (need_write && !handle_pool[i].writable) {
        _dos_close(handle_pool[i].dos_fd);
        handle_pool[i].in_use = 0;
        break;
      }
      handle_pool[i].seq = ++g_lru_seq;
      return handle_pool[i].dos_fd;
    }
  }

  if (open_dos_raw(fname, need_write, &fd) != 0) return -1;
  slot = alloc_pool_slot();
  handle_pool[slot].in_use = 1;
  handle_pool[slot].fss = fss;
  handle_pool[slot].dos_fd = fd;
  handle_pool[slot].writable = (uint8_t)(need_write ? 1 : 0);
  handle_pool[slot].seq = ++g_lru_seq;
  return fd;
}

/* Raw DOS seek (INT 21h AH=42h) on a _dos_open/_dos_creat handle. */
static int dos_seek(int dos_fd, unsigned long offset) {
  union REGS r;
  memset(&r, 0, sizeof(r));
  r.h.ah = 0x42;
  r.h.al = 0x00; /* SEEK_SET */
  r.w.bx = (unsigned short)dos_fd;
  r.w.cx = (unsigned short)(offset >> 16);
  r.w.dx = (unsigned short)(offset & 0xFFFFu);
  int386(0x21, &r, &r);
  if (r.x.cflag) return -1;
  return 0;
}

int fs_normalize_root(const char *input, char *out, size_t outsz) {
  size_t len;
  char *p;
  if (_fullpath(out, input, outsz) == NULL) return -1;
  for (p = out; *p != '\0'; p++) {
    if (*p == '/') *p = '\\';
  }
  len = strlen(out);
  if (len == 2 && out[1] == ':' && len + 1 < outsz) {
    out[2] = '\\';
    out[3] = '\0';
    len = 3;
  }
  while (len > 3 && out[len - 1] == '\\') {
    out[--len] = '\0';
  }
  return 0;
}

void fs_join_path(char *out, size_t outsz, const char *root, const char *rel) {
  size_t pos = 0;
  size_t rlen;

  if (outsz == 0) return;
  rlen = strlen(root);
  if (rlen >= outsz) rlen = outsz - 1;
  memcpy(out, root, rlen);
  pos = rlen;

  while (*rel == '/' || *rel == '\\') rel++;

  if (*rel != '\0') {
    if (pos > 0 && out[pos - 1] != '\\' && pos + 1 < outsz) {
      out[pos++] = '\\';
    }
    while (*rel != '\0' && pos + 1 < outsz) {
      char c = *rel++;
      if (c == '/') c = '\\';
      if (c == '\\' && pos > 0 && out[pos - 1] == '\\') continue;
      out[pos++] = c;
    }
  }
  out[pos] = '\0';

  while (pos > 3 && out[pos - 1] == '\\') {
    out[--pos] = '\0';
  }
}

void fs_shutdown(void) {
  unsigned short i;
  for (i = 0; i < HANDLE_POOL_SIZE; i++) {
    if (handle_pool[i].in_use) {
      _dos_close(handle_pool[i].dos_fd);
      handle_pool[i].in_use = 0;
      handle_pool[i].dos_fd = -1;
    }
  }
  for (i = 0; i < FSDB_SIZE; i++) {
    if (fsdb[i].name != NULL) {
      free(fsdb[i].name);
      freedirlist(fsdb[i].dirlist);
      memset(&fsdb[i], 0, sizeof(struct sfsdb));
    }
  }
}

unsigned short getitemss(const char *f) {
  unsigned short i, firstfree = 0xFFFFu, oldest = 0;
  time_t now = time(NULL);
  uint32_t h = hash_path(f);

  for (i = 0; i < (unsigned short)FSDB_SIZE; i++) {
    if (fsdb[i].name != NULL && fsdb[i].hash == h &&
        stricmp(fsdb[i].name, f) == 0) {
      fsdb[i].lastused = now;
      return i;
    }
    if (fsdb[i].name != NULL && (now - fsdb[i].lastused) > 3600) {
      closefile(i);
      free(fsdb[i].name);
      freedirlist(fsdb[i].dirlist);
      memset(&fsdb[i], 0, sizeof(struct sfsdb));
    }
    if (firstfree == 0xFFFFu && fsdb[i].name == NULL) {
      firstfree = i;
    } else if (fsdb[i].name != NULL && fsdb[oldest].lastused > fsdb[i].lastused) {
      oldest = i;
    }
  }

  if (firstfree == 0xFFFFu) {
    firstfree = oldest;
    closefile(oldest);
    free(fsdb[oldest].name);
    freedirlist(fsdb[oldest].dirlist);
    memset(&fsdb[oldest], 0, sizeof(struct sfsdb));
  }

  fsdb[firstfree].name = strdup(f);
  if (fsdb[firstfree].name == NULL) {
    fprintf(stderr, "ERROR: OUT OF MEM!\n");
    return 0xFFFFu;
  }
  fsdb[firstfree].hash = h;
  fsdb[firstfree].lastused = now;
  return firstfree;
}

char *sstoitem(unsigned short ss) {
  if (ss >= FSDB_SIZE) return NULL;
  return fsdb[ss].name;
}

char upchar(char c) {
  if (c >= 'a' && c <= 'z') c -= ('a' - 'A');
  return c;
}

void filename2fcb(char *d, const char *s) {
  int i;
  for (i = 0; i < 11; i++) d[i] = ' ';
  for (i = 0; i < 8; i++) {
    if (s[i] != '.') break;
    d[i] = '.';
  }
  for (; i < 8; i++) {
    if (s[i] == '.' || s[i] == 0) break;
    if (s[i] == '*') {
      for (; i < 8; i++) d[i] = '?';
      break;
    }
    d[i] = upchar(s[i]);
  }
  while (*s != '.' && *s != 0) s++;
  if (*s == 0) return;
  s++;
  d += 8;
  for (i = 0; i < 3; i++) {
    if (s[i] == '.' || s[i] == 0) break;
    if (s[i] == '*') {
      for (; i < 3; i++) d[i] = '?';
      break;
    }
    d[i] = upchar(s[i]);
  }
}

static void vollabel2fcb(char *d, const char *s) {
  int i = 0;
  memset(d, ' ', 11);
  while (*s != '\0' && i < 11) {
    if (*s != '.') {
      d[i++] = upchar(*s);
    }
    s++;
  }
}

static int matchfile2mask(const char *msk, const char *fil) {
  int i;
  for (i = 0; i < 11; i++) {
    if (upchar(fil[i]) != upchar(msk[i]) && msk[i] != '?') return -1;
  }
  return 0;
}

unsigned char getitemattr(const char *i, struct fileprops *fprops, unsigned char fatflag) {
  struct find_t ft;
  (void)fatflag;

  if (i == NULL || *i == '\0') return 0xFF;

  if (is_root_drive(i)) {
    unsigned drv = (unsigned)(upchar(i[0]) - 'A' + 1);
    struct diskfree_t df;
    if (_dos_getdiskfree(drv, &df) != 0) return 0xFF;
    if (fprops != NULL) {
      memset(fprops, 0, sizeof(struct fileprops));
      memset(fprops->fcbname, ' ', 11);
      fprops->fattr = FAT_DIR;
    }
    return FAT_DIR;
  }

  if (has_wildcards(i)) return 0xFF;

  if (_dos_findfirst(i, _A_RDONLY | _A_HIDDEN | _A_SYSTEM | _A_SUBDIR | _A_ARCH, &ft) != 0) {
    return 0xFF;
  }
  _dos_findclose(&ft);

  if (fprops != NULL) {
    memset(fprops, 0, sizeof(struct fileprops));
    filename2fcb(fprops->fcbname, ft.name);
    fprops->fattr = (unsigned char)ft.attrib;
    fprops->ftime = ((unsigned long)ft.wr_date << 16) | (unsigned long)ft.wr_time;
    fprops->fsize = (ft.attrib & _A_SUBDIR) ? 0ul : ft.size;
  }
  return (unsigned char)ft.attrib;
}

int setitemattr(const char *i, unsigned char fattr) {
  unsigned dos_attr = (unsigned)(fattr & (_A_RDONLY | _A_HIDDEN | _A_SYSTEM | _A_ARCH));
  close_handle_by_path(i);
  if (_dos_setfileattr(i, dos_attr) != 0) return -1;
  return 0;
}

static long gendirlist(struct sfsdb *root) {
  char searchpat[512];
  struct find_t ft;
  struct sdirlist *lastnode = NULL, *newnode;
  long res = 0;

  freedirlist(root->dirlist);
  root->dirlist = NULL;

  fs_join_path(searchpat, sizeof(searchpat), root->name, "*.*");
  if (_dos_findfirst(searchpat, _A_RDONLY | _A_HIDDEN | _A_SYSTEM | _A_SUBDIR | _A_ARCH, &ft) != 0) {
    /* On an empty root directory _dos_findfirst returns non-zero (no files),
     * which is not an I/O error if the directory itself exists. */
    if (changedir(root->name) == 0) return 0;
    return -1;
  }

  do {
    newnode = calloc(1, sizeof(struct sdirlist));
    if (newnode == NULL) {
      fprintf(stderr, "ERROR: out of mem!\n");
      break;
    }
    filename2fcb(newnode->fprops.fcbname, ft.name);
    newnode->fprops.fattr = (unsigned char)ft.attrib;
    newnode->fprops.ftime = ((unsigned long)ft.wr_date << 16) | (unsigned long)ft.wr_time;
    newnode->fprops.fsize = (ft.attrib & _A_SUBDIR) ? 0ul : ft.size;

    if (lastnode == NULL) {
      root->dirlist = newnode;
    } else {
      lastnode->next = newnode;
    }
    lastnode = newnode;
    res++;
  } while (_dos_findnext(&ft) == 0);

  _dos_findclose(&ft);
  return res;
}

int findfile(struct fileprops *f, unsigned short dss, const char *fcbtmpl,
             unsigned char attr, unsigned short *nth, int flags) {
  int n = 0;
  struct sdirlist *dirlist;
  (void)flags;

  if (dss >= FSDB_SIZE || fsdb[dss].name == NULL) return -1;

  /* Special handling for volume label lookup (attr == 0x08) */
  if (attr == FAT_VOL) {
    char volpat[16];
    struct find_t ft;
    if (*nth != 0) return -1;
    if (strlen(fsdb[dss].name) < 2 || fsdb[dss].name[1] != ':') return -1;
    sprintf(volpat, "%c:\\*.*", upchar(fsdb[dss].name[0]));
    if (_dos_findfirst(volpat, _A_VOLID, &ft) != 0) return -1;
    _dos_findclose(&ft);
    if ((ft.attrib & _A_VOLID) == 0) return -1;
    memset(f, 0, sizeof(struct fileprops));
    vollabel2fcb(f->fcbname, ft.name);
    if (matchfile2mask(fcbtmpl, f->fcbname) != 0) return -1;
    f->fattr = FAT_VOL;
    f->ftime = ((unsigned long)ft.wr_date << 16) | (unsigned long)ft.wr_time;
    f->fsize = 0;
    *nth = 1;
    return 0;
  }

  if (*nth == 0 || fsdb[dss].dirlist == NULL) {
    long count = gendirlist(&fsdb[dss]);
    if (count < 0) {
      DBG("Error: failed to scan dir '%s'\n", fsdb[dss].name);
      return -1;
    }
  }

  for (dirlist = fsdb[dss].dirlist; dirlist != NULL; dirlist = dirlist->next) {
    n++;
    if (n <= *nth) continue;
    if ((dirlist->fprops.fcbname[0] == '.') && (flags & FFILE_ISROOT)) continue;
    if (matchfile2mask(fcbtmpl, dirlist->fprops.fcbname) != 0) continue;
    if ((attr | (dirlist->fprops.fattr & 0x16)) != attr) continue;
    break;
  }

  if (dirlist != NULL) {
    *nth = (unsigned short)n;
    memcpy(f, &(dirlist->fprops), sizeof(struct fileprops));
    return 0;
  }
  return -1;
}

int createfile(struct fileprops *f, const char *d, const char *fn,
               unsigned char attr, unsigned char fatflag,
               unsigned short *out_fss) {
  char fullpath[512];
  int fd;
  unsigned short fss;
  unsigned fdate = 0, ftime = 0;
  unsigned dos_attr = (unsigned)(attr & (_A_RDONLY | _A_HIDDEN | _A_SYSTEM | _A_ARCH));
  (void)fatflag;

  fs_join_path(fullpath, sizeof(fullpath), d, fn);
  close_handle_by_path(fullpath);

  if (_dos_creat(fullpath, dos_attr, &fd) != 0) {
    return -1;
  }

  fss = getitemss(fullpath);
  if (fss == 0xFFFFu) {
    _dos_close(fd);
    return -1;
  }

  /* Keep newly created handle open in writable mode in LRU pool so immediate
   * writes succeed even when created with _A_RDONLY! */
  bind_cached_handle(fss, fd, 1);

  if (f != NULL) {
    memset(f, 0, sizeof(struct fileprops));
    filename2fcb(f->fcbname, fn);
    _dos_getftime(fd, &fdate, &ftime);
    f->ftime = ((unsigned long)fdate << 16) | (unsigned long)ftime;
    f->fattr = (unsigned char)(dos_attr | FAT_ARC);
    f->fsize = 0;
  }
  if (out_fss != NULL) *out_fss = fss;
  return 0;
}

unsigned long long diskinfo(const char *path, unsigned long long *dfree) {
  unsigned drv = 0;
  char root_drv[4];
  uint64_t total64 = 0, free64 = 0;
  struct diskfree_t df;

  if (path != NULL &&
      ((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z')) &&
      path[1] == ':') {
    drv = (unsigned)(upchar(path[0]) - 'A' + 1);
  } else {
    _dos_getdrive(&drv);
  }

  root_drv[0] = (char)('A' + drv - 1);
  root_drv[1] = ':';
  root_drv[2] = '\\';
  root_drv[3] = '\0';

  /* Try FAT32 extended free space first (INT 21h AX=7303h) */
  if (pkt_dos_extfree(root_drv, &total64, &free64) == 0) {
    *dfree = free64;
    return total64;
  }

  /* Fallback to FAT16 INT 21h AH=36h */
  if (_dos_getdiskfree(drv, &df) != 0) return 0;
  total64 = (uint64_t)df.sectors_per_cluster *
            (uint64_t)df.bytes_per_sector *
            (uint64_t)df.total_clusters;
  *dfree  = (uint64_t)df.sectors_per_cluster *
            (uint64_t)df.bytes_per_sector *
            (uint64_t)df.avail_clusters;
  return total64;
}

int makedir(const char *d) {
  return mkdir(d);
}

int remdir(const char *d) {
  close_handles_in_dir(d);
  return rmdir(d);
}

int changedir(const char *d) {
  unsigned char attr = getitemattr(d, NULL, 1);
  if (attr == 0xFF || (attr & FAT_DIR) == 0) return -1;
  return 0;
}

long readfile(unsigned char *buff, unsigned short fss, unsigned long offset, unsigned short len) {
  int fd;
  unsigned bytes_read = 0;

  fd = get_cached_handle(fss, 0);
  if (fd < 0) return -1;
  if (dos_seek(fd, offset) != 0) return -1;
  if (len == 0) return 0;
  if (_dos_read(fd, buff, len, &bytes_read) != 0) return -1;
  return (long)bytes_read;
}

long writefile(unsigned char *buff, unsigned short fss, unsigned long offset, unsigned short len) {
  int fd;
  unsigned bytes_written = 0;

  fd = get_cached_handle(fss, 1);
  if (fd < 0) return -1;
  if (dos_seek(fd, offset) != 0) return -1;

  /* len == 0 means truncate or extend file to `offset` bytes */
  if (_dos_write(fd, buff, len, &bytes_written) != 0) return -1;
  return (long)bytes_written;
}

int delfiles(const char *pattern) {
  char dir[512], searchpat[512], entrypath[512];
  char filfcb[12], entryfcb[12];
  const char *lastsep = NULL, *p;
  struct find_t ft;
  int deleted = 0, saw_ro = 0;
  size_t dlen;

  if (!has_wildcards(pattern)) {
    unsigned char attr = getitemattr(pattern, NULL, 1);
    if (attr == 0xFF) return -1;
    if (attr & (FAT_RO | FAT_DIR)) return -2;
    close_handle_by_path(pattern);
    if (remove(pattern) != 0) return -2;
    return 1;
  }

  for (p = pattern; *p != '\0'; p++) {
    if (*p == '\\' || *p == '/') lastsep = p;
  }
  if (lastsep == NULL) return -1;

  dlen = (size_t)(lastsep - pattern);
  if (dlen == 2 && pattern[1] == ':') dlen = 3; /* keep "X:\\" */
  if (dlen >= sizeof(dir)) return -1;
  memcpy(dir, pattern, dlen);
  dir[dlen] = '\0';

  filename2fcb(filfcb, lastsep + 1);
  close_handles_in_dir(dir);

  fs_join_path(searchpat, sizeof(searchpat), dir, "*.*");
  if (_dos_findfirst(searchpat, _A_RDONLY | _A_HIDDEN | _A_SYSTEM | _A_SUBDIR | _A_ARCH, &ft) != 0) {
    return -1;
  }

  do {
    if (ft.attrib & _A_SUBDIR) continue;
    filename2fcb(entryfcb, ft.name);
    if (matchfile2mask(filfcb, entryfcb) == 0) {
      if (ft.attrib & _A_RDONLY) {
        saw_ro = 1;
        continue;
      }
      fs_join_path(entrypath, sizeof(entrypath), dir, ft.name);
      if (remove(entrypath) == 0) {
        deleted++;
      } else {
        saw_ro = 1;
      }
    }
  } while (_dos_findnext(&ft) == 0);

  _dos_findclose(&ft);
  if (deleted > 0) return deleted;
  if (saw_ro) return -2;
  return -1;
}

int renfile(const char *fn1, const char *fn2) {
  close_handle_by_path(fn1);
  close_handle_by_path(fn2);
  return rename(fn1, fn2);
}

int isfat(const char *d) {
  union REGS r;
  unsigned drv;
  if (d == NULL || d[1] != ':') return -1;
  drv = (unsigned)(upchar(d[0]) - 'A' + 1);
  /* INT 21h AX=4409h: check if drive is remote (bit 12 = 0x1000) */
  memset(&r, 0, sizeof(r));
  r.w.ax = 0x4409;
  r.h.bl = (unsigned char)drv;
  int386(0x21, &r, &r);
  if (r.x.cflag) return 0; /* older DOS or unsupported IOCTL -> assume local FAT */
  if (r.w.dx & 0x1000u) return -1; /* remote / CD-ROM */
  return 0;
}

long getfopsize(unsigned short fss) {
  struct fileprops fprops;
  const char *fname;
  if (fss >= FSDB_SIZE) return -1;
  fname = fsdb[fss].name;
  if (fname == NULL) return -1;
  if (getitemattr(fname, &fprops, 1) == 0xFF) return -1;
  return (long)fprops.fsize;
}
