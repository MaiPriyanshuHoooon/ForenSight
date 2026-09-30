#!/usr/bin/env python3
# Regenerates document.pdf, the committed born-digital PDF tools/verify-bundle.sh expects
# crossplatform.contentextraction's PdfPig path to read.
#
# Why this fixture exists (2026-09-29): the 0.9.5 macOS release shipped a single-file build where
# EVERY PDF failed content extraction (TypeInitializationException in PdfPig's
# ReflectionGraphicsStateOperationFactory), and verify-bundle.sh still passed — its only "document"
# fixture was document.txt, which never touches PdfPig (or NPOI/OpenMcdf/MimeKit). A bundle whose
# PDF/Office/email parsers are all broken looked identical to a clean one. This fixture, and the
# report-marker check in verify-bundle.sh that reads it, close that gap.
#
# No PDF-writer dependency — hand-built the same way tests/.../ContentExtractionModuleTests.cs'
# BuildMinimalPdfBytes does, so the bytes are deterministic across OSes and need no fonts/libraries.
import pathlib

TEXT = "FORENSIGHT PDF FIXTURE pdf.fixture@forensight.invalid card on file 4242 4242 4242 4242"


def build_pdf(text: str) -> bytes:
    escaped = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    objs = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /MediaBox [0 0 300 300] /Contents 5 0 R >>",
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    stream_body = f"BT /F1 12 Tf 20 200 Td ({escaped}) Tj ET"
    stream_obj = f"<< /Length {len(stream_body.encode('ascii'))} >>\nstream\n{stream_body}\nendstream"

    out = "%PDF-1.4\n"
    offsets = []
    for i, obj in enumerate(objs):
        offsets.append(len(out.encode("ascii")))
        out += f"{i + 1} 0 obj\n{obj}\nendobj\n"
    offsets.append(len(out.encode("ascii")))  # object 5, the content stream
    out += f"5 0 obj\n{stream_obj}\nendobj\n"

    xref_offset = len(out.encode("ascii"))
    out += "xref\n0 6\n0000000000 65535 f \n"
    for off in offsets:
        out += f"{off:010d} 00000 n \n"
    out += f"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF"
    return out.encode("ascii")


def main():
    out = pathlib.Path(__file__).with_name("document.pdf")
    data = build_pdf(TEXT)
    out.write_bytes(data)
    print(f"wrote {out} ({len(data)} bytes)")


if __name__ == "__main__":
    main()
