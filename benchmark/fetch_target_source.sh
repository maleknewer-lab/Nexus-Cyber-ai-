#!/usr/bin/env bash
# Clone the Juice Shop SOURCE for static analysis (SAST). No docker needed.
# Pinned to the same tag as the docker image for a consistent benchmark.
set -euo pipefail

TAG="v17.1.1"
DEST="$(cd "$(dirname "$0")" && pwd)/target-src"

if [ -d "$DEST/.git" ]; then
  echo "Source already present at $DEST"
  exit 0
fi

echo "Cloning OWASP Juice Shop $TAG source into $DEST ..."
git clone --depth 1 --branch "$TAG" \
  https://github.com/juice-shop/juice-shop.git "$DEST"
echo "Done. SAST will scan: $DEST"
