Get-NetFirewallRule | Where-Object { $_.Enabled -eq $true -and $_.Direction -eq "Inbound" } |
ForEach-Object {
  $rule = $_
  $portFilter = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $rule
  $addressFilter = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $rule
  $appFilter = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $rule

  # Extract values
  [PSCustomObject]@{
  DisplayName  =$rule.DisplayName
  Action       =$rule.Action
  Protocol     =$portFilter.Protocol -join ", "
  LocalPort    =$portFilter.LocalPort -join ", "
  RemotePort   =$portFilter.RemotePort -join ", "
  IcmpType     =$portFilter.IcmpType -join ", "
  DynamicTarget=$portFilter.DynamicTarget -join ", "
  LocalAddress =$addressFilter.LocalAddress -join ", "
  RemoteAddress=$addressFilter.RemoteAddress -join ", "
  Program      =$appFilter.Program -join ", "
  }
} | Format-List *

