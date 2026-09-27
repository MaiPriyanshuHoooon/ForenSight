#!/bin/bash
export DISPLAY=:0
export XAUTHORITY=$(ls /run/user/1000/.mutter-Xwaylandauth.* | head -1)
xhost +SI:localuser:root >/dev/null
sudo -n env DISPLAY=$DISPLAY XAUTHORITY=$XAUTHORITY HOME=/home/priyanshu SUDO_USER=priyanshu FORENSIGHT_ELEVATION_ATTEMPTED=1 setsid ~/fs/ForenSight/linux-arm64/ForenSight >/tmp/fs-gui.log 2>&1 < /dev/null &
sleep 15
pgrep -a ForenSight | cut -c1-80
tail -3 /tmp/fs-gui.log
GDK_BACKEND=x11 python3 ~/fs/shot.py /tmp/lin1.png && echo shot
