#!/bin/sh
# usage: page.sh NN-slug "Title" [variant]  -> writes NN-slug.html and NN-slug-variant.html
d="$(dirname "$0")"; slug=$1
mk(){ cat > "$d/$1.html" <<H
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>$2 - ForenSight</title><link rel="stylesheet" href="../foundation.css"><link rel="stylesheet" href="b2.css"></head>
<body><div class="app"><div class="main"><div class="page"></div></div></div>
<script src="../shell.js"></script><script src="b2.js"></script>$3<script src="$slug.js"></script></body></html>
H
}
mk "$slug" "$2" ""
[ -n "$3" ] && mk "$slug-$3" "$2" "<script>window.VARIANT=\"$3\"</script>"
