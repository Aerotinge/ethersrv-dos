/*
 * pktdrv.c - Crynwr Packet Driver interface for 32-bit protected-mode DOS
 * (OpenWatcom / DPMI)
 *
 * Uses DPMI INT 31h (AX=0100h, 0101h, 0200h, 0002h, 0300h) and a 16-bit
 * real-mode receiver callback stub placed inside conventional DOS memory
 * so NIC IRQs never require a real-to-protected DPMI callback switch.
 *
 * Distributed under the terms of the MIT License.
 */

#include <dos.h>
#include <i86.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "pktdrv.h"

#define PKT_RX_SLOTS   16
#define PKT_RX_MASK    (PKT_RX_SLOTS - 1)
#define PKT_SLOT_SIZE  1536  /* 0x0600 bytes; assumed by rm_rx_stub */
#define PKT_STUB_SIZE  128

/* Crynwr Packet Driver function codes (AH) */
#define PKT_FN_DRIVER_INFO   0x01
#define PKT_FN_ACCESS_TYPE   0x02
#define PKT_FN_RELEASE_TYPE  0x03
#define PKT_FN_SEND_PKT      0x04
#define PKT_FN_GET_ADDRESS   0x06

/* DPMI real-mode call structure (INT 31h AX=0300h) */
#pragma pack(push, 1)
struct dpmi_rmi {
  uint32_t edi;
  uint32_t esi;
  uint32_t ebp;
  uint32_t reserved;
  uint32_t ebx;
  uint32_t edx;
  uint32_t ecx;
  uint32_t eax;
  uint16_t flags;
  uint16_t es;
  uint16_t ds;
  uint16_t fs;
  uint16_t gs;
  uint16_t ip;
  uint16_t cs;
  uint16_t sp;
  uint16_t ss;
};

/* FAT32 INT 21h AX=7303h ExtGetDskFreSpcStruc (44 bytes) */
struct fat32_extfree {
  uint16_t size;
  uint16_t level;
  uint32_t sectors_per_cluster;
  uint32_t bytes_per_sector;
  uint32_t avail_clusters;
  uint32_t total_clusters;
  uint32_t avail_phys_sectors;
  uint32_t total_phys_sectors;
  uint32_t avail_alloc_units;
  uint32_t total_alloc_units;
  uint8_t  reserved[8];
};

/* Shared conventional-memory block (< 1 MiB).
 * Offsets of wr_idx..rx_buf MUST match rm_rx_stub[] below:
 *   0x0000 wr_idx
 *   0x0002 rd_idx
 *   0x0004 rx_dropped
 *   0x0006 rx_oversize
 *   0x0008 slot_len[16]
 *   0x0028 rx_buf[16][1536]
 */
struct pkt_shmem {
  volatile uint16_t wr_idx;
  volatile uint16_t rd_idx;
  volatile uint16_t rx_dropped;
  volatile uint16_t rx_oversize;
  volatile uint16_t slot_len[PKT_RX_SLOTS];
  uint8_t rx_buf[PKT_RX_SLOTS][PKT_SLOT_SIZE];
  uint8_t tx_buf[PKT_SLOT_SIZE];
  uint8_t type_buf[4];
  uint8_t mac_buf[16];
  char    dos_path_buf[256];
  struct fat32_extfree dos_extfree;
  uint8_t rm_stub[PKT_STUB_SIZE];
};
#pragma pack(pop)

/* 16-bit 8086 real-mode receiver upcall stub (123 bytes).
 * Entered with CS = rm_seg, DS = driver DS:
 *   AX == 0 -> CX=len; return ES:DI = rm_seg:slot or 0000:0000 to drop
 *   AX == 1 -> CX=len; packet copied into buffer; commit slot_len & wr_idx
 */
static const uint8_t rm_rx_stub[123] = {
  0x83, 0xF8, 0x00,             /* cmp  ax, 0 */
  0x75, 0x46,                   /* jne  check_ax1 */
  0x1E, 0x53, 0x52,             /* push ds; push bx; push dx */
  0x0E, 0x1F,                   /* push cs; pop ds */
  0x81, 0xF9, 0x00, 0x06,       /* cmp  cx, 1536 */
  0x77, 0x27,                   /* ja   oversize_drop */
  0x8B, 0x1E, 0x00, 0x00,       /* mov  bx, ds:[0000h] (wr_idx) */
  0x8B, 0xC3,                   /* mov  ax, bx */
  0x40,                         /* inc  ax */
  0x83, 0xE0, 0x0F,             /* and  ax, 0Fh */
  0x3B, 0x06, 0x02, 0x00,       /* cmp  ax, ds:[0002h] (rd_idx) */
  0x74, 0x1D,                   /* je   full_drop */
  0x8B, 0xC3,                   /* mov  ax, bx */
  0xD1, 0xE0,                   /* shl  ax, 1 */
  0x8B, 0xD0,                   /* mov  dx, ax */
  0xD1, 0xE0,                   /* shl  ax, 1 */
  0x03, 0xC2,                   /* add  ax, dx (ax = bx * 6) */
  0x86, 0xC4,                   /* xchg ah, al (ax = bx * 1536) */
  0x83, 0xC0, 0x28,             /* add  ax, 0028h (offsetof rx_buf) */
  0x8B, 0xF8,                   /* mov  di, ax */
  0x0E, 0x07,                   /* push cs; pop es */
  0x5A, 0x5B, 0x1F, 0xCB,       /* pop dx; pop bx; pop ds; retf */
  /* oversize_drop: */
  0xFF, 0x06, 0x06, 0x00,       /* inc  word ptr ds:[0006h] (rx_oversize) */
  0xEB, 0x04,                   /* jmp  short return_zero */
  /* full_drop: */
  0xFF, 0x06, 0x04, 0x00,       /* inc  word ptr ds:[0004h] (rx_dropped) */
  /* return_zero: */
  0x33, 0xC0,                   /* xor  ax, ax */
  0x8E, 0xC0,                   /* mov  es, ax */
  0x33, 0xFF,                   /* xor  di, di */
  0x5A, 0x5B, 0x1F, 0xCB,       /* pop dx; pop bx; pop ds; retf */
  /* check_ax1: */
  0x83, 0xF8, 0x01,             /* cmp  ax, 1 */
  0x75, 0x2A,                   /* jne  done_ret */
  0x1E, 0x53, 0x52,             /* push ds; push bx; push dx */
  0x0E, 0x1F,                   /* push cs; pop ds */
  0x81, 0xF9, 0x00, 0x06,       /* cmp  cx, 1536 */
  0x77, 0x1C,                   /* ja   ax1_done */
  0x8B, 0x1E, 0x00, 0x00,       /* mov  bx, ds:[0000h] (wr_idx) */
  0x8B, 0xC3,                   /* mov  ax, bx */
  0x40,                         /* inc  ax */
  0x83, 0xE0, 0x0F,             /* and  ax, 0Fh */
  0x3B, 0x06, 0x02, 0x00,       /* cmp  ax, ds:[0002h] (rd_idx) */
  0x74, 0x0C,                   /* je   ax1_done */
  0x8B, 0xD3,                   /* mov  dx, bx */
  0xD1, 0xE2,                   /* shl  dx, 1 */
  0x8B, 0xDA,                   /* mov  bx, dx */
  0x89, 0x4F, 0x08,             /* mov  word ptr [bx + 0008h], cx */
  0xA3, 0x00, 0x00,             /* mov  word ptr ds:[0000h], ax */
  /* ax1_done: */
  0x5A, 0x5B, 0x1F,             /* pop dx; pop bx; pop ds */
  /* done_ret: */
  0xCB                          /* retf */
};

static uint16_t g_rm_seg = 0;
static uint16_t g_pm_sel = 0;
static volatile struct pkt_shmem __far *g_shmem = NULL;
static int g_pkt_int = -1;
static int g_pkt_handle = -1;

static int dpmi_alloc_dos(uint16_t paragraphs, uint16_t *rm_seg_out, uint16_t *pm_sel_out) {
  union REGS r;
  memset(&r, 0, sizeof(r));
  r.w.ax = 0x0100;
  r.w.bx = paragraphs;
  int386(0x31, &r, &r);
  if (r.x.cflag) return -1;
  *rm_seg_out = r.w.ax;
  *pm_sel_out = r.w.dx;
  return 0;
}

static void dpmi_free_dos(uint16_t pm_sel) {
  union REGS r;
  memset(&r, 0, sizeof(r));
  r.w.ax = 0x0101;
  r.w.dx = pm_sel;
  int386(0x31, &r, &r);
}

static int dpmi_get_rm_vect(uint8_t vec, uint16_t *seg_out, uint16_t *off_out) {
  union REGS r;
  memset(&r, 0, sizeof(r));
  r.w.ax = 0x0200;
  r.h.bl = vec;
  int386(0x31, &r, &r);
  if (r.x.cflag) return -1;
  *seg_out = r.w.cx;
  *off_out = r.w.dx;
  return 0;
}

static int dpmi_seg_to_desc(uint16_t rm_seg, uint16_t *sel_out) {
  union REGS r;
  memset(&r, 0, sizeof(r));
  r.w.ax = 0x0002;
  r.w.bx = rm_seg;
  int386(0x31, &r, &r);
  if (r.x.cflag) return -1;
  *sel_out = r.w.ax;
  return 0;
}

static int dpmi_sim_int(uint8_t vec, struct dpmi_rmi *rmi) {
  union REGS r;
  struct SREGS sr;
  memset(&r, 0, sizeof(r));
  segread(&sr);
  r.w.ax = 0x0300;
  r.h.bl = vec;
  r.h.bh = 0;
  r.w.cx = 0;
  sr.es = FP_SEG(rmi);
  r.x.edi = FP_OFF(rmi);
  int386x(0x31, &r, &r, &sr);
  if (r.x.cflag) return -1;
  return 0;
}

static int is_pkt_driver_at(int vec) {
  uint16_t rm_cs, rm_ip, pm_sel;
  void __far *sigptr;
  if (dpmi_get_rm_vect((uint8_t)vec, &rm_cs, &rm_ip) != 0) return 0;
  if (rm_cs == 0 && rm_ip == 0) return 0;
  if (dpmi_seg_to_desc(rm_cs, &pm_sel) != 0) return 0;
  sigptr = MK_FP(pm_sel, (unsigned)rm_ip + 3u);
  return (_fmemcmp(sigptr, "PKT DRVR", 8) == 0);
}

static int pkt_driver_info(int vec, uint8_t *class_out) {
  struct dpmi_rmi rmi;
  memset(&rmi, 0, sizeof(rmi));
  rmi.eax = (PKT_FN_DRIVER_INFO << 8) | 0xFFu;
  if (dpmi_sim_int((uint8_t)vec, &rmi) != 0) return -1;
  if (rmi.flags & 1) return -1;
  *class_out = (uint8_t)((rmi.ecx >> 8) & 0xFFu);
  return 0;
}

int pkt_init(int intno, uint8_t *mac_out) {
  uint16_t paragraphs;
  struct dpmi_rmi rmi;
  int vec, found = -1;
  uint8_t drv_class;

  if (g_shmem != NULL) return g_pkt_int;

  paragraphs = (uint16_t)((sizeof(struct pkt_shmem) + 15u) >> 4);
  if (dpmi_alloc_dos(paragraphs, &g_rm_seg, &g_pm_sel) != 0) {
    fprintf(stderr, "ERROR: failed to allocate conventional DOS memory via DPMI\n");
    return -1;
  }

  g_shmem = (volatile struct pkt_shmem __far *)MK_FP(g_pm_sel, 0);
  _fmemset((void __far *)g_shmem, 0, sizeof(struct pkt_shmem));
  _fmemcpy((void __far *)g_shmem->rm_stub, rm_rx_stub, sizeof(rm_rx_stub));
  g_shmem->type_buf[0] = 0xED;
  g_shmem->type_buf[1] = 0xF5;

  if (intno > 0) {
    if (is_pkt_driver_at(intno)) {
      found = intno;
    } else {
      fprintf(stderr, "ERROR: no packet driver signature at INT 0x%02X\n", intno);
      pkt_shutdown();
      return -1;
    }
  } else {
    for (vec = 0x60; vec <= 0x7F; vec++) {
      if (is_pkt_driver_at(vec)) {
        drv_class = 1;
        if (pkt_driver_info(vec, &drv_class) == 0 && drv_class != 1) {
          continue; /* skip non-Ethernet packet drivers */
        }
        found = vec;
        break;
      }
    }
    if (found < 0) {
      fprintf(stderr, "ERROR: no Ethernet Crynwr Packet Driver found (INT 60h..7Fh)\n");
      pkt_shutdown();
      return -1;
    }
  }

  /* access_type(if_class=1, if_type=0xFFFF, if_number=0, type=0xEDF5, typelen=2, receiver) */
  memset(&rmi, 0, sizeof(rmi));
  rmi.eax = (PKT_FN_ACCESS_TYPE << 8) | 1u;
  rmi.ebx = 0xFFFFu;
  rmi.edx = 0u;
  rmi.ecx = 2u;
  rmi.ds  = g_rm_seg;
  rmi.esi = offsetof(struct pkt_shmem, type_buf);
  rmi.es  = g_rm_seg;
  rmi.edi = offsetof(struct pkt_shmem, rm_stub);
  if (dpmi_sim_int((uint8_t)found, &rmi) != 0 || (rmi.flags & 1)) {
    fprintf(stderr, "ERROR: packet driver access_type() failed at INT 0x%02X (DH=%02Xh)\n",
            found, (unsigned)((rmi.edx >> 8) & 0xFFu));
    pkt_shutdown();
    return -1;
  }

  g_pkt_int = found;
  g_pkt_handle = (int)(rmi.eax & 0xFFFFu);

  /* get_address(handle, buf, 6) */
  memset(&rmi, 0, sizeof(rmi));
  rmi.eax = (PKT_FN_GET_ADDRESS << 8);
  rmi.ebx = (uint16_t)g_pkt_handle;
  rmi.ecx = 6u;
  rmi.es  = g_rm_seg;
  rmi.edi = offsetof(struct pkt_shmem, mac_buf);
  if (dpmi_sim_int((uint8_t)g_pkt_int, &rmi) != 0 || (rmi.flags & 1)) {
    fprintf(stderr, "ERROR: packet driver get_address() failed\n");
    pkt_shutdown();
    return -1;
  }
  _fmemcpy(mac_out, (const void __far *)g_shmem->mac_buf, 6);

  return g_pkt_int;
}

int pkt_recv(uint8_t *buf, int maxlen) {
  uint16_t rd, wr, len;
  if (g_shmem == NULL) return 0;
  rd = g_shmem->rd_idx;
  wr = g_shmem->wr_idx;
  if (rd == wr) return 0;

  len = g_shmem->slot_len[rd];
  if (len > PKT_SLOT_SIZE) len = PKT_SLOT_SIZE;
  if ((int)len > maxlen) {
    g_shmem->rd_idx = (uint16_t)((rd + 1u) & PKT_RX_MASK);
    return 0;
  }

  _fmemcpy(buf, (const void __far *)g_shmem->rx_buf[rd], len);
  g_shmem->rd_idx = (uint16_t)((rd + 1u) & PKT_RX_MASK);
  return (int)len;
}

int pkt_send(const uint8_t *buf, int len) {
  struct dpmi_rmi rmi;
  int sendlen = len;
  if (g_shmem == NULL || g_pkt_handle < 0) return -1;
  if (len <= 0 || len > PKT_SLOT_SIZE) return -1;

  _fmemcpy((void __far *)g_shmem->tx_buf, buf, (size_t)len);
  if (sendlen < 60) {
    _fmemset((void __far *)(g_shmem->tx_buf + sendlen), 0, (size_t)(60 - sendlen));
    sendlen = 60;
  }

  memset(&rmi, 0, sizeof(rmi));
  rmi.eax = (PKT_FN_SEND_PKT << 8);
  rmi.ecx = (uint16_t)sendlen;
  rmi.ds  = g_rm_seg;
  rmi.esi = offsetof(struct pkt_shmem, tx_buf);
  if (dpmi_sim_int((uint8_t)g_pkt_int, &rmi) != 0 || (rmi.flags & 1)) {
    return -1;
  }
  return 0;
}

uint32_t pkt_get_dropped(void) {
  if (g_shmem == NULL) return 0;
  return (uint32_t)g_shmem->rx_dropped + (uint32_t)g_shmem->rx_oversize;
}

int pkt_dos_extfree(const char *root_drive, uint64_t *total_bytes, uint64_t *free_bytes) {
  struct dpmi_rmi rmi;
  uint64_t bpc;
  size_t pathlen;

  if (g_shmem == NULL || root_drive == NULL) return -1;
  pathlen = strlen(root_drive);
  if (pathlen == 0 || pathlen >= sizeof(g_shmem->dos_path_buf)) return -1;

  _fmemcpy((void __far *)g_shmem->dos_path_buf, root_drive, pathlen + 1u);
  _fmemset((void __far *)&g_shmem->dos_extfree, 0, sizeof(struct fat32_extfree));
  g_shmem->dos_extfree.size = sizeof(struct fat32_extfree);

  memset(&rmi, 0, sizeof(rmi));
  rmi.eax = 0x7303u;
  rmi.ecx = sizeof(struct fat32_extfree);
  rmi.ds  = g_rm_seg;
  rmi.edx = offsetof(struct pkt_shmem, dos_path_buf);
  rmi.es  = g_rm_seg;
  rmi.edi = offsetof(struct pkt_shmem, dos_extfree);
  if (dpmi_sim_int(0x21, &rmi) != 0) return -1;
  if ((rmi.flags & 1) || (rmi.eax & 0xFFFFu) == 0x7300u) return -1;

  bpc = (uint64_t)g_shmem->dos_extfree.sectors_per_cluster *
        (uint64_t)g_shmem->dos_extfree.bytes_per_sector;
  *total_bytes = bpc * (uint64_t)g_shmem->dos_extfree.total_clusters;
  *free_bytes  = bpc * (uint64_t)g_shmem->dos_extfree.avail_clusters;
  return 0;
}

void pkt_shutdown(void) {
  struct dpmi_rmi rmi;
  if (g_pkt_handle >= 0 && g_pkt_int >= 0) {
    memset(&rmi, 0, sizeof(rmi));
    rmi.eax = (PKT_FN_RELEASE_TYPE << 8);
    rmi.ebx = (uint16_t)g_pkt_handle;
    dpmi_sim_int((uint8_t)g_pkt_int, &rmi);
    g_pkt_handle = -1;
    g_pkt_int = -1;
  }
  if (g_pm_sel != 0) {
    dpmi_free_dos(g_pm_sel);
    g_pm_sel = 0;
    g_rm_seg = 0;
  }
  g_shmem = NULL;
}
