# Third-party: USBPcap driver interface header

- File: `USBPcap.h` (unmodified copy)
- Source: https://github.com/desowin/usbpcap — `USBPcapDriver/include/USBPcap.h`
- Upstream commit: `8dac53227813839841cdd21d0247f6d2fd9e1380`
- License: BSD-2-Clause, Copyright (c) 2013-2019 Tomasz Moń

This header defines the IOCTL interface of the official, Microsoft-signed USBPcap
driver (tested with release 1.5.4.0). usbpcap_worker talks to the driver only
through this interface and never modifies or redistributes the driver.
