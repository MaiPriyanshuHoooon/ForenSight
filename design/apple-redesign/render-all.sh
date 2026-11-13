#!/bin/bash
# Re-renders every top screen PNG: bash design/apple-redesign/render-all.sh
cd "$(dirname "$0")"
for p in dashboard:0 dashboard-why:1000 dashboard-hover:0 correlation:0 correlation-drawer:1000 correlation-filtered:0 story:0 story-hover:0 story-chapter:0 machine-summary:0 machine-summary-fde:1000; do
  n=${p%%:*}; h=${p#*:}; swift render.swift top/$n.html png/top-$n.png 1600 $h | tail -1
done
