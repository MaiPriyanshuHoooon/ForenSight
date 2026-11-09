#!/bin/zsh
# usage: mk.sh NN slug [state] [title]
cd "$(dirname $0)"; f="$1-$2${3:+-$3}"
cat > $f.html <<H
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>$2 - ForenSight</title><link rel="stylesheet" href="../foundation.css"><link rel="stylesheet" href="b1.css"></head>
<body><div class="app"><div class="main"><div class="page"></div></div></div>
<script src="../shell.js"></script><script>${3:+window.VARIANT='$3';}${4}</script><script src="b1.js"></script><script src="$1-$2.js"></script></body></html>
H
