#!/bin/sh
# Downloads the sources of src/rules/pci.json into a folder. Usage: fetch.sh <folder> [Linux branch or tag]
set -eu
dir=${1:?usage: fetch.sh <folder> [Linux branch or tag]}
linux=https://raw.githubusercontent.com/torvalds/linux/${2:-master}/drivers/net
mkdir -p "$dir"
get() { echo "$1"; curl -fsSL --retry 2 -o "$dir/$1" "$2"; }

for f in igc/igc_hw.h igc/igc_main.c igb/igb_main.c; do get "${f#*/}" "$linux/ethernet/intel/$f"; done
get igb_hw.h "$linux/ethernet/intel/igb/e1000_hw.h"
get e1000e_hw.h "$linux/ethernet/intel/e1000e/hw.h"
get e1000e_netdev.c "$linux/ethernet/intel/e1000e/netdev.c"
get r8169_main.c "$linux/ethernet/realtek/r8169_main.c"
get aq_common.h "$linux/ethernet/aquantia/atlantic/aq_common.h"
get aq_pci.c "$linux/ethernet/aquantia/atlantic/aq_pci_func.c"
get alx_reg.h "$linux/ethernet/atheros/alx/reg.h"
get alx_main.c "$linux/ethernet/atheros/alx/main.c"
get mt7921_pci.c "$linux/wireless/mediatek/mt76/mt7921/pci.c"
get iwl_drv.c "$linux/wireless/intel/iwlwifi/pcie/drv.c"
for f in rtw8822ce rtw8821ce rtw8723de; do get $f.c "$linux/wireless/realtek/rtw88/$f.c"; done
for f in rtw8851be rtw8852ae rtw8852be rtw8852ce rtw8922ae; do get $f.c "$linux/wireless/realtek/rtw89/$f.c"; done
get pci.ids https://raw.githubusercontent.com/pciutils/pciids/master/pci.ids
get pnp.ids https://raw.githubusercontent.com/vcrhonek/hwdata/master/pnp.ids
get edid.md https://raw.githubusercontent.com/linuxhw/EDID/master/DigitalDisplay.md
get oui.txt https://standards-oui.ieee.org/oui/oui.txt
get loldrivers.json https://www.loldrivers.io/api/drivers.json
