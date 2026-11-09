#!/bin/zsh
# usage: r.sh NN-slug[-state] [height]
cd "$(dirname $0)/.."; swift render.swift artifacts/$1.html png/art-$1.png 1600 ${2:-0} 2>&1 | tail -1
