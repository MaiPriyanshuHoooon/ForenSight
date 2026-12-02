# Seeds an unlocked BitLocker VHDX (V:) so the memory key scan has a real FVEK to recover and prove.
$vhd = 'C:\ForenSight\seed\bl-test.vhdx'
New-Item -ItemType Directory -Force -Path C:\ForenSight\seed | Out-Null
if (-not (Test-Path $vhd)) {
  "create vdisk file=`"$vhd`" maximum=512 type=expandable`nselect vdisk file=`"$vhd`"`nattach vdisk`ncreate partition primary`nformat fs=ntfs quick label=BLTEST`nassign letter=V" | Out-File -Encoding ascii C:\ForenSight\seed\dp.txt
  diskpart /s C:\ForenSight\seed\dp.txt | Out-Null
} else {
  "select vdisk file=`"$vhd`"`nattach vdisk" | Out-File -Encoding ascii C:\ForenSight\seed\dp2.txt
  diskpart /s C:\ForenSight\seed\dp2.txt | Out-Null
}
Set-Content V:\secret.txt 'bitlocker seed file'
$pw = ConvertTo-SecureString 'ForenSight-Seed-2026!' -AsPlainText -Force
if ((Get-BitLockerVolume V:).VolumeStatus -eq 'FullyDecrypted') {
  Enable-BitLocker -MountPoint V: -EncryptionMethod XtsAes128 -UsedSpaceOnly -PasswordProtector -Password $pw | Out-Null
}
while ((Get-BitLockerVolume V:).VolumeStatus -ne 'FullyEncrypted') { Start-Sleep 2 }
Get-BitLockerVolume V: | Select MountPoint,VolumeStatus,EncryptionMethod,LockStatus | Format-List
