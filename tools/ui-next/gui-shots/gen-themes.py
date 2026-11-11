#!/usr/bin/env python3
# Regenerates the ThemeDictionaries blocks in Theme.axaml and App.axaml from the design/apple-redesign tokens.
import re, sys
GUI = "src/ForenSight.Gui/"

def rgb(h): h = h.lstrip('#'); return tuple(int(h[i:i+2], 16) for i in (0, 2, 4))
def mix(a, b, k): return tuple(round(x * k + y * (1 - k)) for x, y in zip(rgb(a), rgb(b)))
def hx(c, a=1.0):  # #AARRGGBB
    r, g, b = rgb(c) if isinstance(c, str) else c
    return "#%02X%02X%02X%02X" % (round(a * 255), r, g, b)

BLUE_SEV = dict(low="#30d158", medium="#ffd60a", high="#ff9f0a", critical="#ff453a")
PAPER_SEV = dict(low="#248a3d", medium="#a86a00", high="#c93400", critical="#d70015")
LIGHT_TXT = (240, 246, 255)

def dark(canvas, raised, white, tint, strong, glow, sev, bg_kind, fill_rgb=(150, 195, 255), onTint="#03101f",
         label=(240, 246, 255), hair=(140, 185, 255), sidebar="#0c1730", card_solid="#0a1325"):
    return dict(variant="dark", canvas=canvas, raised=raised, tint=tint, strong=strong, glow=glow, sev=sev, bg=bg_kind,
                fill=fill_rgb, onTint=onTint, label=label, hair=hair, sidebar=sidebar, card=card_solid)

THEMES = {
    "Dark": dark("#050a15", "#0a1325", None, "#3d9bff", "#78b9ff", "#0a84ff", BLUE_SEV, "pool"),
    "Horizon": dark("#030407", "#0a0c11", None, "#3d9bff", "#78b9ff", "#0a64e6", BLUE_SEV, "horizon", fill_rgb=(255, 255, 255),
                    hair=(255, 255, 255), sidebar="#0a1120", card_solid="#0a0c11", label=(244, 246, 250)),
    "Spruce": dark("#03100c", "#071a14", None, "#5ad8cc", "#8de8df", "#1ebe96", BLUE_SEV, "pool", fill_rgb=(150, 255, 215),
                   hair=(140, 240, 205), sidebar="#06201a", card_solid="#071a14", onTint="#02140f", label=(238, 252, 247)),
    "Ember": dark("#0d0806", "#170f0b", None, "#f3dcc4", "#fff0e0", "#dc6428", BLUE_SEV, "pool", fill_rgb=(255, 220, 190),
                  hair=(255, 210, 175), sidebar="#1a0f0a", card_solid="#170f0b", onTint="#2a1508", label=(255, 245, 235)),
}
PAPER = dict(variant="light", canvas="#f2efe8", raised="#ffffff", tint="#2450c8", strong="#1d43ad", glow="#2450c8",
             sev=PAPER_SEV, bg="paper", fill=(40, 36, 28), onTint="#ffffff", label=(20, 22, 28), hair=(40, 36, 28),
             sidebar="#e7e2d7", card="#fffdf9")

def tokens(t):
    d = t["variant"] == "dark"
    f, h, l = t["fill"], t["hair"], t["label"]
    tr = rgb(t["tint"]); s = t["sev"]
    P = {}
    def add(k, v): P[k] = v
    def sc(k, c, a=1.0): add(k, f'<SolidColorBrush x:Key="{k}" Color="{hx(c, a)}" />')
    add("BgBaseColor", f'<Color x:Key="BgBaseColor">{hx(t["canvas"])}</Color>')
    sc("BgBaseBrush", t["canvas"])
    add("BgSurfaceColor", f'<Color x:Key="BgSurfaceColor">{hx(t["raised"])}</Color>')
    sc("BgSurfaceBrush", t["raised"])
    add("BgTertiaryColor", f'<Color x:Key="BgTertiaryColor">{hx(t["card"])}</Color>')
    sc("BgTertiaryBrush", t["card"])
    sc("GlassBgBrush", f if d else rgb(t["card"]), .05 if d else .78)
    sc("GlassBorderBrush", h, .12 if d else .11)
    sc("LiveSurfaceBrush", rgb(t["card"]), 1)
    sc("BorderRestBrush", h, .12 if d else .11)
    sc("BorderHoverGlowBrush", tr, .5)
    sc("AccentCyanBrush", t["tint"]); sc("GlowBlueBrush", t["tint"]); sc("GlowBlueLightBrush", t["strong"]); sc("GlowBlueLighterBrush", t["strong"])
    sc("SecondaryVioletBrush", "#a78bfa" if d else "#6d28d9")
    sc("SuccessEmeraldBrush", s["low"]); sc("WarningAmberBrush", s["medium"]); sc("HighRoseBrush", s["high"])
    sc("CriticalRedBrush", s["critical"]); sc("DangerBrush", s["critical"])
    sc("LowSlateBrush", s["low"]); sc("LowSlateFillBrush", s["low"], .16)
    sc("TextPrimaryBrush", l, .95 if d else .94)
    sc("TextSecondaryBrush", l, .74 if d else .70)
    sc("TextMutedBrush", l, .62 if d else .62)
    sc("OnAccentBrush", t["onTint"])
    sc("AccentHoverBrush", t["strong"]); sc("AccentPressBrush", tuple(int(x * .8) for x in tr))
    sc("PendingHoverBrush", f, .13 if d else .09)
    for k, a in (("08", .08), ("10", .10), ("12", .12), ("15", .15), ("16", .16)): sc(f"AccentWash{k}Brush", tr, a)
    sc("AccentSelectionBrush", tr, .35 if d else .25)
    for k, a in (("10", .10), ("14", .14), ("18", .18), ("30", .30)): sc(f"BlueWash{k}Brush", tr, a if d else a * .8)
    for k, a in (("10", .10), ("12", .12), ("18", .18)): sc(f"RoseWash{k}Brush", s["critical"], a)
    sc("RoseBorder55Brush", s["critical"], .55)
    sc("AmberWash18Brush", s["medium"], .16); sc("RedWash25Brush", s["critical"], .2)
    sc("HighWash18Brush", s["high"], .16)
    sc("EmeraldWash18Brush", s["low"], .15)
    sc("OptionPillWashBrush", tr, .12)
    for nm, key in (("Seize", "critical"), ("Review", "medium"), ("Low", "low")):
        add(f"VerdictWash{nm}Brush", f'<LinearGradientBrush x:Key="VerdictWash{nm}Brush" StartPoint="0%,0%" EndPoint="70%,100%"><GradientStop Offset="0" Color="{hx(s[key], .26 if d else .16)}" /><GradientStop Offset="0.6" Color="{hx(s[key], .06)}" /><GradientStop Offset="1" Color="{hx(s[key], 0)}" /></LinearGradientBrush>')
    sc("FillHoverBrush", f, .095 if d else .075); sc("FillRestBrush", f, .055 if d else .045)
    sc("HairlineStrongBrush", h, .22 if d else .20)
    sc("InputBgBrush", (0, 4, 14) if d else (255, 255, 255), .35 if d else .7)
    sc("SidebarBgBrush", t["sidebar"], .94)
    add("HoverGlowShadow", f'<BoxShadows x:Key="HoverGlowShadow">0 8 24 -12 {hx(t["glow"], .35)}</BoxShadows>')
    add("AccentGlowShadow", f'<BoxShadows x:Key="AccentGlowShadow">0 6 18 -8 {hx(t["glow"], .55 if d else .35)}</BoxShadows>')
    if t["bg"] == "horizon":
        bg = ('<LinearGradientBrush x:Key="PageGradientBrush" StartPoint="0%,0%" EndPoint="0%,100%">'
              f'<GradientStop Offset="0" Color="{hx(mix("#0a64e6", t["canvas"], .45))}" /><GradientStop Offset="0.45" Color="{hx(mix("#0a46b4", t["canvas"], .14))}" />'
              f'<GradientStop Offset="1" Color="{hx(t["canvas"], 1)}" /></LinearGradientBrush>')
        bg = bg.replace('Offset="0" Color="#73', 'Offset="0" Color="#73')  # kept literal
    else:
        a0 = .3 if d else .06
        bg = ('<RadialGradientBrush x:Key="PageGradientBrush" Center="15%,0%" GradientOrigin="15%,0%" RadiusX="85%" RadiusY="70%">'
              f'<GradientStop Offset="0" Color="{hx(mix(t["glow"], t["canvas"], a0))}" /><GradientStop Offset="1" Color="{hx(t["canvas"], 1)}" /></RadialGradientBrush>')
    if t["bg"] in ("horizon", "pool"):
        pass
    add("PageGradientBrush", bg)
    add("GridOverlayBrush", f'<SolidColorBrush x:Key="GridOverlayBrush" Color="#00000000" />')
    add("SpinnerCometBrush", f'<ConicGradientBrush x:Key="SpinnerCometBrush" Angle="0"><GradientStop Offset="0.00" Color="{hx(tr,0)}" /><GradientStop Offset="0.06" Color="{hx(tr,0)}" /><GradientStop Offset="0.75" Color="{hx(tr,.35)}" /><GradientStop Offset="1.00" Color="{hx(tr,1)}" /></ConicGradientBrush>')
    add("SpinnerGlowBrush", f'<RadialGradientBrush x:Key="SpinnerGlowBrush"><GradientStop Offset="0.0" Color="{hx(tr,.25)}" /><GradientStop Offset="1.0" Color="{hx(tr,0)}" /></RadialGradientBrush>')
    return P

def fluent(t):
    d = t["variant"] == "dark"; tr = rgb(t["tint"]); l = t["label"]; f = t["fill"]
    out = []
    def sc(k, c, a=1.0): out.append(f'        <SolidColorBrush x:Key="{k}" Color="{hx(c, a)}" />')
    sc("ButtonBackgroundPointerOver", f, .13); sc("ButtonBackgroundPressed", f, .2)
    sc("ButtonBorderBrushPointerOver", tr, .5); sc("ButtonBorderBrushPressed", tr, .7)
    sc("ButtonForegroundPointerOver", l, .95); sc("ButtonForegroundPressed", l, .95)
    sc("TextControlBackgroundPointerOver", f, .08); sc("TextControlBorderBrushPointerOver", tr, .5)
    sc("TextControlForegroundPointerOver", l, .95)
    sc("CheckBoxCheckBackgroundFillUncheckedPointerOver", tr, .18); sc("CheckBoxCheckBackgroundStrokeUncheckedPointerOver", tr, .85)
    sc("CheckBoxForegroundUncheckedPointerOver", l, .95); sc("CheckBoxForegroundCheckedPointerOver", l, .95)
    sc("ComboBoxBackgroundPointerOver", f, .13); sc("ComboBoxBorderBrushPointerOver", tr, .5)
    sc("ListBoxItemBackgroundPointerOver", f, .1)
    out.append(f'        <Color x:Key="SystemAccentColor">{hx(t["tint"])}</Color>')
    sc("ToggleSwitchFillOn", tr); sc("ToggleSwitchFillOnPointerOver", rgb(t["strong"])); sc("ToggleSwitchFillOnPressed", rgb(t["strong"]))
    sc("ToggleSwitchStrokeOn", tr, 0); sc("ToggleSwitchStrokeOnPointerOver", tr, 0)
    sc("CheckBoxCheckBackgroundFillChecked", tr); sc("CheckBoxCheckBackgroundFillCheckedPointerOver", rgb(t["strong"])); sc("CheckBoxCheckBackgroundStrokeChecked", tr)
    sc("CheckBoxCheckBackgroundStrokeCheckedPointerOver", rgb(t["strong"])); sc("CheckBoxCheckGlyphForegroundChecked", rgb(t["onTint"]))
    for k in ("ExpanderHeaderBackground", "ExpanderHeaderBackgroundPointerOver", "ExpanderHeaderBackgroundPressed", "ExpanderContentBackground", "ExpanderHeaderBorderBrush", "ExpanderContentBorderBrush"):
        sc(k, f, {"ExpanderHeaderBackground": .05, "ExpanderHeaderBackgroundPointerOver": .09, "ExpanderHeaderBackgroundPressed": .12}.get(k, 0 if "Content" in k and "Border" not in k else .1))
    sc("ExpanderHeaderForeground", l, .95); sc("ExpanderHeaderForegroundPointerOver", l, .95); sc("ExpanderHeaderForegroundPressed", l, .95)
    ib = ((0, 4, 14), .35) if d else ((255, 255, 255), .7)
    sc("TextControlBackground", ib[0], ib[1]); sc("TextControlBackgroundFocused", ib[0], ib[1]); sc("TextControlBorderBrush", t["hair"], .22 if d else .2)
    sc("TextControlBorderBrushFocused", tr, .9); sc("TextControlForeground", l, .95)
    sc("ComboBoxBackground", ib[0], ib[1]); sc("ComboBoxBorderBrush", t["hair"], .22 if d else .2)
    sc("ButtonBackground", f, .055); sc("ButtonBorderBrush", t["hair"], .22 if d else .2); sc("ButtonForeground", l, .95)
    sc("ToggleSwitchKnobFillOn", (255, 255, 255) if d else (255, 255, 255), 1); sc("ToggleSwitchKnobFillOff", (255, 255, 255), .95)
    sc("ToggleSwitchKnobFillOnPointerOver", (255, 255, 255), 1); sc("ToggleSwitchKnobFillOffPointerOver", (255, 255, 255), 1)
    sc("ToggleSwitchFillOff", f, .16); sc("ToggleSwitchFillOffPointerOver", f, .22); sc("ToggleSwitchStrokeOff", f, 0); sc("ToggleSwitchStrokeOffPointerOver", f, 0)
    return "\n".join(out)

ALL = dict(THEMES); ALL["Light"] = PAPER
ORDER = ["Dark", "Horizon", "Spruce", "Ember", "Light"]

def key(n): return n if n in ('Dark', 'Light') else '{x:Static m:AppThemeVariants.%s}' % n

def block(kind):
    s = ["      <ResourceDictionary.ThemeDictionaries>"]
    for name in ORDER:
        t = ALL[name]
        s.append(f'        <ResourceDictionary x:Key="{key(name)}">')
        s.append("\n".join("          " + v for v in tokens(t).values()) if kind == "theme" else fluent(t))
        s.append("        </ResourceDictionary>")
    s.append("      </ResourceDictionary.ThemeDictionaries>")
    return "\n".join(s)

for fn, kind in (("Styles/Theme.axaml", "theme"), ("App.axaml", "app")):
    p = GUI + fn; src = open(p).read()
    new = re.sub(r"      <ResourceDictionary\.ThemeDictionaries>.*?</ResourceDictionary\.ThemeDictionaries>", lambda m: block(kind), src, count=1, flags=re.S)
    open(p, "w").write(new)
print("ok")
