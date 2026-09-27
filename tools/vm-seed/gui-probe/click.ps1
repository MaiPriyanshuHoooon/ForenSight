param([string]$Name)
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
Add-Type -Namespace W -Name U -MemberDefinition '[DllImport("user32.dll")] public static extern bool SetCursorPos(int x,int y); [DllImport("user32.dll")] public static extern void mouse_event(int f,int x,int y,int d,int e); [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();'
[W.U]::SetProcessDPIAware() | Out-Null
$p=Get-Process ForenSight | Select-Object -First 1
$root=[System.Windows.Automation.AutomationElement]::RootElement
$win=$root.FindFirst([System.Windows.Automation.TreeScope]::Children,(New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ProcessIdProperty,$p.Id)))
$e=$win.FindAll([System.Windows.Automation.TreeScope]::Descendants,[System.Windows.Automation.Condition]::TrueCondition) | Where-Object { $_.Current.Name -like "$Name*" } | Select-Object -First 1
$r=$e.Current.BoundingRectangle
Add-Content C:\fs\ui.log "$Name at $r"
[W.U]::SetCursorPos([int]($r.X+$r.Width/2),[int]($r.Y+$r.Height/2)) | Out-Null
[W.U]::mouse_event(2,0,0,0,0); [W.U]::mouse_event(4,0,0,0,0)
Start-Sleep 3
& C:\fs\shot.ps1
