# dump-detector
A Windows driver that detects memory dumping in real time : )
It plants canary pages across the physical memory and uses CPU cache timing to notice when they're read, which makes it tool-agnostic.

## Demonstration
Successfully tested against WinPmem (all 3 acquisition methods), DumpIt and FTK Imager, including compressed and encrypted dumps!

<img width="396" height="177" alt="dump-detector popup for WinPmem" src="demo-winpmem.png" />
<img width="396" height="177" alt="dump-detector popup for WinPmem mini" src="demo-winpmem-mini.png" />
<img width="396" height="177" alt="dump-detector popup for DumpIt" src="demo-dumpit.png" />
<img width="396" height="177" alt="dump-detector popup for FTK Imager" src="demo-ftk-imager.png" />

## How it works

1. **Canaries** - At load, the driver plants up to 256 canary pages across the physical memory, with more of them near its start. Nothing but a memory dumping tool should ever read many of them.
2. **Cache timing** - Every millisecond, the driver times a read of each canary, then flushes it from the CPU cache. A fast read means it was already cached (L1-L3), so someone else has just read it.
3. **Naming** - To find out which process read the canary, the driver times how fast each core can read it. The fastest one still has it in its own cache, so the process running on that core gets a vote.
4. **Alert** - After 24 reads, the driver sends the PID with the most votes to `dump-detector-alert.exe`, which pops up an alert.

## Usage
On a test machine with test signing on (`bcdedit /set testsigning on`, then reboot), from the `Release` folder:

1. Run `install.cmd` as admin
2. Run `dump-detector-alert.exe` and keep it open
3. Dump memory, e.g. `winpmem64.exe -1 C:\temp\out.raw`

### Limitations
- Dumps taken from outside the running OS (hypervisor snapshots, Direct Memory Access, etc) aren't detected.
- The process name is a best guess, as it's based on timing, though it is pretty reliable : )

## Disclaimer
This project is developed for educational and research purposes only.
