using System.Runtime.InteropServices;

// pdf-render <pdf> <page-index-0> <width-px> <height-px> <out-file>
// Renders one PDF page with pdfium to raw RGB24 rows (width*3 bytes each) in <out-file>. Reads the PDF read-only,
// writes only <out-file> (which must not exist), opens no socket, keeps no cache. Exit: 0 ok, 2 usage, 3 open, 4 page, 5 render, 6 write.
// Spawned by ForenSight.Modules PdfPageRender with an argument array, only after its SHA-256 matched the signed acquirer manifest.

const long MaxPdfBytes = 256L * 1024 * 1024; // matches the caller's cap; a bigger file is refused, never streamed
const int MaxEdge = 4096;

if (args.Length != 5 || !int.TryParse(args[1], out var pageIndex) || pageIndex < 0
    || !int.TryParse(args[2], out var width) || !int.TryParse(args[3], out var height)
    || width is < 1 or > MaxEdge || height is < 1 or > MaxEdge)
{
    Console.Error.WriteLine("usage: pdf-render <pdf> <page-index-0> <width-px 1-4096> <height-px 1-4096> <out-file>");
    return 2;
}

// Load pdfium from beside this executable only, never from a system search path a target could plant into.
NativeLibrary.SetDllImportResolver(typeof(Pdfium).Assembly, (name, _, _) =>
    name == Pdfium.Lib ? NativeLibrary.Load(Path.Combine(AppContext.BaseDirectory, Pdfium.FileName)) : IntPtr.Zero);

byte[] pdf;
try
{
    using var fs = new FileStream(args[0], FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
    if (fs.Length is 0 or > MaxPdfBytes) { Console.Error.WriteLine($"size {fs.Length} outside 0 < n <= {MaxPdfBytes}"); return 3; }
    pdf = new byte[fs.Length];
    fs.ReadExactly(pdf);
}
catch (Exception ex) { Console.Error.WriteLine($"open: {ex.GetType().Name}"); return 3; }

var rgb = new byte[width * 3 * height];
Pdfium.FPDF_InitLibrary();
try
{
    unsafe
    {
        fixed (byte* buf = pdf)
        {
            var doc = Pdfium.FPDF_LoadMemDocument64(buf, (nuint)pdf.Length, null);
            if (doc == IntPtr.Zero) { Console.Error.WriteLine($"load: pdfium error {Pdfium.FPDF_GetLastError()}"); return 3; }
            try
            {
                if (pageIndex >= Pdfium.FPDF_GetPageCount(doc)) { Console.Error.WriteLine("page out of range"); return 4; }
                var page = Pdfium.FPDF_LoadPage(doc, pageIndex);
                if (page == IntPtr.Zero) { Console.Error.WriteLine("page did not load"); return 4; }
                try
                {
                    var bmp = Pdfium.FPDFBitmap_Create(width, height, 0);
                    if (bmp == IntPtr.Zero) { Console.Error.WriteLine("bitmap alloc failed"); return 5; }
                    try
                    {
                        Pdfium.FPDFBitmap_FillRect(bmp, 0, 0, width, height, 0xFFFFFFFF);
                        Pdfium.FPDF_RenderPageBitmap(bmp, page, 0, 0, width, height, 0, Pdfium.FPDF_ANNOT);
                        var src = (byte*)Pdfium.FPDFBitmap_GetBuffer(bmp);
                        var stride = Pdfium.FPDFBitmap_GetStride(bmp);
                        // BGRx -> RGB24, row by row (stride may pad).
                        for (var y = 0; y < height; y++)
                        {
                            var row = src + (long)y * stride;
                            var o = y * width * 3;
                            for (var x = 0; x < width; x++, o += 3)
                            {
                                rgb[o] = row[x * 4 + 2];
                                rgb[o + 1] = row[x * 4 + 1];
                                rgb[o + 2] = row[x * 4];
                            }
                        }
                    }
                    finally { Pdfium.FPDFBitmap_Destroy(bmp); }
                }
                finally { Pdfium.FPDF_ClosePage(page); }
            }
            finally { Pdfium.FPDF_CloseDocument(doc); }
        }
    }
}
finally { Pdfium.FPDF_DestroyLibrary(); }

try
{
    using var outFs = new FileStream(args[4], FileMode.CreateNew, FileAccess.Write, FileShare.None);
    outFs.Write(rgb);
}
catch (Exception ex) { Console.Error.WriteLine($"write: {ex.GetType().Name}"); return 6; }
return 0;

static unsafe partial class Pdfium
{
    public const string Lib = "pdfium";
    public static readonly string FileName = OperatingSystem.IsWindows() ? "pdfium.dll" : OperatingSystem.IsMacOS() ? "libpdfium.dylib" : "libpdfium.so";
    public const int FPDF_ANNOT = 0x01;

    [LibraryImport(Lib)] public static partial void FPDF_InitLibrary();
    [LibraryImport(Lib)] public static partial void FPDF_DestroyLibrary();
    [LibraryImport(Lib)] public static partial IntPtr FPDF_LoadMemDocument64(void* data, nuint size, byte* password);
    [LibraryImport(Lib)] public static partial uint FPDF_GetLastError();
    [LibraryImport(Lib)] public static partial int FPDF_GetPageCount(IntPtr doc);
    [LibraryImport(Lib)] public static partial IntPtr FPDF_LoadPage(IntPtr doc, int index);
    [LibraryImport(Lib)] public static partial void FPDF_ClosePage(IntPtr page);
    [LibraryImport(Lib)] public static partial void FPDF_CloseDocument(IntPtr doc);
    [LibraryImport(Lib)] public static partial IntPtr FPDFBitmap_Create(int width, int height, int alpha);
    [LibraryImport(Lib)] public static partial int FPDFBitmap_FillRect(IntPtr bmp, int left, int top, int width, int height, uint color);
    [LibraryImport(Lib)] public static partial void FPDF_RenderPageBitmap(IntPtr bmp, IntPtr page, int x, int y, int w, int h, int rotate, int flags);
    [LibraryImport(Lib)] public static partial IntPtr FPDFBitmap_GetBuffer(IntPtr bmp);
    [LibraryImport(Lib)] public static partial int FPDFBitmap_GetStride(IntPtr bmp);
    [LibraryImport(Lib)] public static partial void FPDFBitmap_Destroy(IntPtr bmp);
}
