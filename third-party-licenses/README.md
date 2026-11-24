# Third-party licence texts

Full licence texts for the third-party components ForenSight ships. `THIRD-PARTY-NOTICES.md`, beside this folder, names each component, its version and its licence. This folder holds the texts those notices refer to.

Texts come from the component's own package, source tree or release archive where one exists. The generic family texts in `licence-texts/` come from the SPDX licence list; where a text there has a copyright placeholder, the component's own notice (in the other folders, or in `nuget/PACKAGE-INDEX.tsv`) carries the real copyright line.

| Folder | Component | Licence text to read |
|---|---|---|
| `dotnet/` | .NET 8 runtime (`Microsoft.NETCore.App.Runtime` 8.0.29) | `LICENSE.TXT`, `THIRD-PARTY-NOTICES.TXT` (covers zlib, Brotli, ICU and other code inside the runtime) |
| `nuget/` | Every managed package in the Cli and Gui projects | `PACKAGE-INDEX.tsv` lists each package, its declared licence, authors and copyright. Package-supplied licence and notice files sit in `<package>-<version>/`. SkiaSharp and HarfBuzzSharp `THIRD-PARTY-NOTICES.txt` cover Skia, ANGLE, libwebp and others. |
| `npm/` | Report front-end (Chart.js, treemap, force-graph, d3 family, Tailwind output, and the rest) | `<package>-<version>/LICENSE`. `bezier-js` shipped without a licence file; the text is upstream's `LICENSE.md`. |
| `fonts/` | Inter | `Inter-LICENSE.txt` (SIL OFL-1.1) |
| `native/` | OCR closures: Tesseract, Leptonica, libtiff, libjpeg-turbo, libpng, libwebp, giflib, OpenJPEG, LERC, libdeflate, zlib, zstd, xz, lz4, libarchive, libb2, bzip2, curl, libssh2, OpenSSL, libxml2, libpsl, ICU, libiconv, LLVM libc++, GCC runtime | `<library>-<licence file>`. Linux uses the GCC runtime (GPL-3.0 with the GCC Runtime Library Exception): `licence-texts/GPL-3.0-only.txt`, `licence-texts/GCC-exception-3.1.txt`, `native/gcc-COPYING.RUNTIME.txt`. Windows ships `iconv.dll` and `charset.dll` (GNU libiconv, LGPL-2.1): `native/libiconv-COPYING.LIB.txt`. |
| `native/pdfium/` | PDFium and the libraries built into it (PDF page renderer) | one file per bundled library. FreeType is taken under its FTL option, which needs this credit line in the product documentation: "Portions of this software are copyright (c) The FreeType Project (www.freetype.org). All rights reserved." |
| `native/` | YARA-X, AVML, tessdata | `yara-x-LICENSE.txt` (BSD-3-Clause), `avml-LICENSE.txt` (MIT), `tessdata_fast-LICENSE.txt` (Apache-2.0) |
| `rust/` | Rust crates compiled into YARA-X 1.19.0 and AVML 0.20.0 | `yara-x-1.19.0-crates.txt`, `avml-0.20.0-crates.txt`: every crate with its licence expression and the licence files from the crate package |
| `android/` | Kotlin standard library inside the Android Collector APK | `kotlin-LICENSE.txt` (Apache-2.0), `kotlin-NOTICE.txt` (Apache-2.0 section 4(d) notice) |
| `licence-texts/` | Generic texts: MIT, Apache-2.0 (with LLVM-exception), BSD-2/3-Clause, ISC, MPL-1.1, MPL-2.0, OFL-1.1, LGPL-2.1, GPL-3.0, GCC runtime exception, zlib, libpng, Unicode-3.0, curl, IJG, FTL, 0BSD, BSL-1.0, CC0-1.0, Unlicense, bzip2 | |

## Source for MPL and LGPL components

Every MPL and LGPL component below ships unmodified, as a separate file.

| Component | Licence | Source |
|---|---|---|
| OpenMcdf 2.3.0 | MPL-2.0 | https://github.com/ironfede/openmcdf |
| UTF.Unknown 2.5.1 | MPL-1.1 | https://github.com/CharsetDetector/UTF-unknown |
| GNU libiconv (Windows OCR `iconv.dll`, `charset.dll`) | LGPL-2.1 | https://ftp.gnu.org/gnu/libiconv/ |

## Not covered by a text here

* Microsoft Visual C++ runtime DLLs in the Windows OCR closure are Microsoft distributable code, not open source. Their terms are in `THIRD-PARTY-NOTICES.md`.
* Android Platform-Tools (`adb`) is not on the sidecar yet. When it is added, copy `NOTICE.txt` from the Platform-Tools package into this folder.
