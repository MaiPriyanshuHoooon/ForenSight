#!/bin/sh
# Inert synthetic file. Its only job is to have a YARA-candidate extension and an unknown hash,
# so tools/verify-bundle.sh proves the sidecar YARA binary and rules actually loaded and ran.
echo "ForenSight bundle-verification fixture - this script does nothing and is never executed."
