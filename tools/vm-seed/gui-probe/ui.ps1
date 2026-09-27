Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
$log='C:\fs\ui.log'; Set-Content $log ''
$p=Get-Process ForenSight | Select-Object -First 1
$root=[System.Windows.Automation.AutomationElement]::RootElement
$cond=New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ProcessIdProperty,$p.Id)
$win=$root.FindFirst([System.Windows.Automation.TreeScope]::Children,$cond)
$pat=$null; if($win.TryGetCurrentPattern([System.Windows.Automation.WindowPattern]::Pattern,[ref]$pat)){ $pat.SetWindowVisualState('Maximized') }
Start-Sleep 1
$all=$win.FindAll([System.Windows.Automation.TreeScope]::Descendants,[System.Windows.Automation.Condition]::TrueCondition)
$hit=$null
foreach($e in $all){ $n=$e.Current.Name; if($n -match 'Licens'){ Add-Content $log ("{0} | {1}" -f $e.Current.ControlType.ProgrammaticName,$n); if(-not $hit){$hit=$e} } }
if($hit){
  $o=$null
  if($hit.TryGetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern,[ref]$o)){ $o.Select(); Add-Content $log 'selected' }
  elseif($hit.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern,[ref]$o)){ $o.Invoke(); Add-Content $log 'invoked' }
  else { $w=$hit; while($w -and -not $w.TryGetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern,[ref]$o)){ $w=[System.Windows.Automation.TreeWalker]::ControlViewWalker.GetParent($w) }; if($o){$o.Select(); Add-Content $log 'selected parent'} }
}
Start-Sleep 3
& C:\fs\shot.ps1
