            ethersrv-dos (OpenWatcom 32-bit Protected-Mode DOS port)
            Based on ethersrv-linux Copyright (C) 2017, 2018 Mateusz Viste
                       http://etherdfs.sourceforge.net


ethersrv-dos is an implementation of EtherSRV for DOS. It allows a DOS
computer to share its drive over Ethernet with multiple DOS clients running
EtherDFS.

Requirements:
  * 386+ CPU with DPMI / DOS/4GW (or DOS/32A / CauseWay) extender
  * An Ethernet Crynwr Packet Driver loaded (e.g. NE2000.COM 0x60 ...)
  * OpenWatcom v2 to build from source

How to build:
  wmake -f Makefile.wat
  (or override DOS extender: wmake -f Makefile.wat EXTENDER=dos32a)

  Note: If deploying with DOS/4GW, ensure DOS4GW.EXE is in the same directory
  or in PATH (or bind DOS/32A / CauseWay stub).

How to run:
  ethersrv [options] directory [directory2] ... [directoryN]

Examples:
  ethersrv C:\SHARE
  ethersrv -p 0x60 D:\ E:\GAMES

Options:
  -p <int>   Packet driver interrupt vector (default: auto-scan 0x60..0x7F)
  -f         Ignored (DOS server always runs in foreground)
  -h         Show usage help

Quit:
  Press ESC, Q, or Ctrl+C to cleanly release the packet driver and flush/close
  all cached file handles.

===[ License ]================================================================

ethersrv-dos is distributed under the terms of the MIT License, as listed
below.

Copyright (C) 2017, 2018 Mateusz Viste

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
