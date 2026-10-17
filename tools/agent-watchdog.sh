#!/bin/bash
# Exits (waking the main session) when a dotnet test/build process runs longer than LIMIT minutes.
LIMIT=${1:-20}
secs() { local t=$1 d=0 h=0 m s; [[ $t == *-* ]] && { d=${t%%-*}; t=${t#*-}; }
  IFS=: read -ra p <<< "$t"; if ((${#p[@]}==3)); then h=$((10#${p[0]})); m=$((10#${p[1]})); s=$((10#${p[2]})); else m=$((10#${p[0]})); s=$((10#${p[1]})); fi
  echo $((d*86400+h*3600+m*60+s)); }
while true; do
  while read -r pid et cmd; do
    [[ -z $pid ]] && continue
    if (( $(secs "$et") > LIMIT*60 )); then
      cwd=$(lsof -a -p "$pid" -d cwd -Fn 2>/dev/null | sed -n 's/^n//p')
      echo "STUCK? pid=$pid elapsed=$et cwd=$cwd"; echo "cmd=${cmd:0:200}"; exit 0
    fi
  done < <(ps -Ao pid=,etime=,command= | grep -E 'vstest.console|dotnet test|dotnet build|testhost' | grep -v grep)
  sleep 60
done
