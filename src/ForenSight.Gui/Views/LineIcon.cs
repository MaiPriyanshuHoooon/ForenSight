using Avalonia;
using Avalonia.Controls.Primitives;
using Avalonia.Media;
using ForenSight.Gui.Models;

namespace ForenSight.Gui.Views;

/// <summary>A 24px-grid stroked line icon drawn from <see cref="ModulePresentation.Icons"/>; takes its colour from Foreground and scales to Width/Height.</summary>
public sealed class LineIcon : TemplatedControl
{
    static LineIcon() => AffectsRender<LineIcon>(IconProperty, ForegroundProperty);

    public static readonly StyledProperty<string?> IconProperty = AvaloniaProperty.Register<LineIcon, string?>(nameof(Icon));
    public string? Icon { get => GetValue(IconProperty); set => SetValue(IconProperty, value); }

    protected override Size MeasureOverride(Size availableSize) => new(double.IsNaN(Width) ? 20 : Width, double.IsNaN(Height) ? 20 : Height);

    public override void Render(DrawingContext context)
    {
        if (Icon is null || !ModulePresentation.Icons.TryGetValue(Icon, out var data)) return;
        var scale = Math.Min(Bounds.Width, Bounds.Height) / 24.0;
        using var _ = context.PushTransform(Matrix.CreateScale(scale, scale));
        context.DrawGeometry(null, new Pen(Foreground, 1.6, lineCap: PenLineCap.Round, lineJoin: PenLineJoin.Round), StreamGeometry.Parse(data));
    }
}
