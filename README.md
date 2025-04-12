# NPK packer

## builds
mkdir -p build; cd build
while true; do inotifywait --event modify ../main.c; cmake ../ && make && ./npk-packer -i ~/Downloads/routeros-7.18.2-mmips.npk -a parse_npk ; done

## checks

clang-format
scan-build make
make CHECK="$(which smatch) --full-path" CC="$(which cgcc)"
valgrind npk-packer
