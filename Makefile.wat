# OpenWatcom Makefile for ethersrv-dos (32-bit Protected-Mode DOS)
# Run: wmake -f Makefile.wat
#
# Target extender: DOS/4GW (default). Can be overridden with:
#   wmake -f Makefile.wat EXTENDER=dos32a
#   wmake -f Makefile.wat EXTENDER=causeway

!ifndef EXTENDER
EXTENDER = dos4g
!endif

CC      = wcc386
LINK    = wcl386
CFLAGS  = -bt=dos -3r -ox -wx -zq -I.
LFLAGS  = -bt=dos -l=$(EXTENDER) -zq

OBJS = ethersrv-dos.obj fs-dos.obj pktdrv.obj

all: ethersrv.exe

ethersrv.exe: $(OBJS)
	$(LINK) $(LFLAGS) -fe=ethersrv.exe $(OBJS)

ethersrv-dos.obj: ethersrv-dos.c fs-dos.h pktdrv.h debug.h
	$(CC) $(CFLAGS) ethersrv-dos.c

fs-dos.obj: fs-dos.c fs-dos.h pktdrv.h debug.h
	$(CC) $(CFLAGS) fs-dos.c

pktdrv.obj: pktdrv.c pktdrv.h
	$(CC) $(CFLAGS) pktdrv.c

clean: .SYMBOLIC
	rm -f *.obj *.err ethersrv.exe
