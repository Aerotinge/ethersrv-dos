/*
 * fs-dos.h - Native DOS (FAT16/FAT32) filesystem abstraction for ethersrv
 *
 * Refactored from fs.h (Copyright (C) 2017 Mateusz Viste) for 32-bit
 * protected-mode DOS (OpenWatcom).
 * Distributed under the terms of the MIT License.
 */

#ifndef FS_DOS_H_SENTINEL
#define FS_DOS_H_SENTINEL

#include <stddef.h>
#include <stdint.h>

struct fileprops {
  char fcbname[12];  /* FCB-style file name (FILE0001TXT) */
  unsigned long fsize;
  unsigned long ftime;
  unsigned char fattr;
};

/* DOS/FAT attribs: 1=RO 2=HID 4=SYS 8=VOL 16=DIR 32=ARCH 64=DEVICE */
#define FAT_RO   1
#define FAT_HID  2
#define FAT_SYS  4
#define FAT_VOL  8
#define FAT_DIR 16
#define FAT_ARC 32
#define FAT_DEV 64

/* flags used with findfile() calls */
#define FFILE_ISROOT 1
#define FFILE_ISFAT  2

/* Normalize a user-supplied root directory path using _fullpath().
 * Returns 0 on success, non-zero on failure. */
int fs_normalize_root(const char *input, char *out, size_t outsz);

/* Join a normalized drive root and a client-supplied relative DOS path into a
 * normalized DOS path (backslashes, no trailing backslash except "X:\\"). */
void fs_join_path(char *out, size_t outsz, const char *root, const char *rel);

/* Initialize / shut down filesystem layer (closes any cached DOS handles). */
void fs_shutdown(void);

/* Returns the "start sector" (16-bit cache ID) of a filesystem item,
 * or 0xffff on error. */
unsigned short getitemss(const char *f);

char *sstoitem(unsigned short ss);

/* Turns a character c into its upper-case variant (ASCII a-z only). */
char upchar(char c);

/* Translates a filename string into a FCB-style block ("FILE0001TXT"). */
void filename2fcb(char *d, const char *s);

/* Provides DOS attributes, size, and timestamp for item i.
 * Returns item's attributes or 0xff on error. */
unsigned char getitemattr(const char *i, struct fileprops *fprops, unsigned char isfat);

/* Set attributes fattr on file i. Returns 0 on success, non-zero otherwise. */
int setitemattr(const char *i, unsigned char fattr);

/* Searches for file matching FCB template tmpl in directory dss with at most
 * attributes attr, updating *fpos. Returns 0 on success, non-zero otherwise. */
int findfile(struct fileprops *f, unsigned short dss, const char *tmpl,
             unsigned char attr, unsigned short *fpos, int flags);

/* Creates or truncates file fn in directory d with attributes attr, and binds
 * its open DOS handle to cache ID *out_fss (if non-NULL).
 * Returns 0 on success, non-zero otherwise. */
int createfile(struct fileprops *f, const char *d, const char *fn,
               unsigned char attr, unsigned char fatflag,
               unsigned short *out_fss);

/* Returns disk total size in bytes, or 0 on error; sets *dfree to available
 * bytes. Supports both FAT16 (INT 21h AH=36h) and FAT32 (INT 21h AX=7303h). */
unsigned long long diskinfo(const char *path, unsigned long long *dfree);

/* Create directory d; returns 0 on success, non-zero otherwise. */
int makedir(const char *d);

/* Remove directory d; returns 0 on success, non-zero otherwise. */
int remdir(const char *d);

/* Check whether directory d exists and is a directory (does NOT mutate CWD).
 * Returns 0 if directory exists, non-zero otherwise. */
int changedir(const char *d);

/* Read len bytes from file fss starting at offset into buff.
 * Returns bytes read or negative on error. */
long readfile(unsigned char *buff, unsigned short fss, unsigned long offset, unsigned short len);

/* Write len bytes from buff to file fss starting at offset (len==0 truncates
 * or extends file to offset). Returns bytes written or negative on error. */
long writefile(unsigned char *buff, unsigned short fss, unsigned long offset, unsigned short len);

/* Close any cached DOS file handle associated with fss. */
void closefile(unsigned short fss);

/* Remove files matching pattern (supports ? and * wildcards).
 * Returns count >= 0 on success, -1 if not found, -2 if access denied (RO). */
int delfiles(const char *pattern);

/* Rename fn1 into fn2. Returns 0 on success, non-zero otherwise. */
int renfile(const char *fn1, const char *fn2);

/* Checks if path resides on a local FAT volume (returns 0 if so, non-zero if
 * remote/CD-ROM/invalid). */
int isfat(const char *d);

/* Returns the size of an open/cached file (or -1 on error). */
long getfopsize(unsigned short fss);

#endif
