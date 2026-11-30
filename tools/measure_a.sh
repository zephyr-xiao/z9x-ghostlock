#!/system/bin/sh
cd /data/local/tmp || exit 1
SLIDE="$1"; LO="$2"; HI="$3"
GLK_SLIDE=$SLIDE GLK_ZL_OFF=0x2d3a000 GLK_PRE_SLOT=0 GLK_PRE_ONLY=1 GLK_CARRIER=v4 GLK_ZEROLOCK=1 GLK_MCAST=1 GLK_MCAST_SCAN=3 ./glk_scan --write1 > pre4.log 2>&1 &
TID=""
for i in $(seq 1 100); do
  TID=$(grep -o "consumer tid=[0-9]*" pre4.log 2>/dev/null | head -1 | cut -d= -f2)
  [ -n "$TID" ] && break
  sleep 0.05
done
echo "TID=$TID LO=$LO HI=$HI" >> pre4.log
sync
./perf_tid "$TID" 8 "$LO" "$HI" > regs4.log 2>&1
sync
echo "perf done" >> pre4.log
sync
