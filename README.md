# NPK packer

## repacking a traditional RouterBOOT YAFFS kernel into YAFFS NPK FS boot/kernel

requires yafut & fwtool

example ramips (needs endian change for ath79 (big endian)—check OpenWrt image makefiles for your target):

```
fn=~/Downloads/openwrt-24.10.1-ramips-mt7621-mikrotik_routerboard-760igs-squashfs-sysupgrade.bin
sd=/mnt/pool_ssd/code/openwrt/staging_dir

# extract metadata
$sd/host/bin/fwtool -s sysupgrade.ucert $fn
$sd/host/bin/fwtool -i sysupgrade.meta $fn
$sd/host/bin/fwtool -q -T -s /dev/null $fn > sysupgrade

# extract rootfs from sysupgrade
dd if=sysupgrade of=rootfs bs=1 skip=$(grep -o -b -a hsqs sysupgrade | cut -d: -f1)

# extract kernel from YAFFS
$sd/host/bin/yafut -C 1040 -B 64k -E -P -S -d sysupgrade -L -l
$sd/host/bin/yafut -t -C 1040 -B 64k -E -P -S -d sysupgrade -L -r -i kernel -o kernel.elf

# pack kernel into NPK
./npk-packer -i kernel.elf -o kernel.npk -a pack_file_into_fs_into_npk

# pack NPK into YAFFS

# from OpenWrt include/image-commands.mk Build/yaffs-filesystem

yaffs_size() {
	file="$1"
	kernel_size=$(stat -c%s "$file")
	kernel_chunks=$(( (kernel_size / 1024) + 1))
	filesystem_chunks=$((kernel_chunks + 3))
	filesystem_blocks=$(( (filesystem_chunks / 63) + 1))
	filesystem_size=$((filesystem_blocks * 64 * 1024))
	filesystem_size_with_reserve=$(( (filesystem_blocks + 2) * 64 * 1024))
	echo "$filesystem_size_with_reserve"
}

head -c $(yaffs_size kernel.npk) /dev/zero | tr "\000" "\377" > yaffs-bootimage.img

$sd/host/bin/yafut -t -d yaffs-bootimage.img -w -i kernel.npk -o bootimage -C 1040 -B 64k -E -P -S -L

dd if=yaffs-bootimage.img of=yaffs-bootimage-padded.img bs=$((0x1000)) conv=sync

# append rootfs
cat yaffs-bootimage-padded.img rootfs > sysupgrade-v7.img

# add metadata
$sd/host/bin/fwtool -I sysupgrade.meta sysupgrade-v7.img

```

## builds

mkdir -p build; cd build
while true; do inotifywait --event modify ../main.c; cmake ../ && make && ./npk-packer -i ~/Downloads/routeros-7.18.2-mmips.npk -a parse_npk ; done

### gcc alone

gcc -std=c23 -D_XOPEN_SOURCE main.c -I/usr/include -L/usr/lib -lz -o main

## checks

clang-format
scan-build make
make CHECK="$(which smatch) --full-path" CC="$(which cgcc)"
valgrind npk-packer
