# Prints the Termius localKey (base64) from Windows Credential Manager to stdout.
# The Termius desktop app stores it as a generic credential "Termius/localKey".
$ErrorActionPreference = 'Stop'
if (-not ('CredHelper' -as [type])) {
  Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public class CredHelper {
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
  public struct CREDENTIAL { public int Flags; public int Type; public string TargetName; public string Comment; public long LastWritten; public int CredentialBlobSize; public IntPtr CredentialBlob; public int Persist; public int AttributeCount; public IntPtr Attributes; public string TargetAlias; public string UserName; }
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
  public static extern bool CredRead(string target, int type, int reserved, out IntPtr credential);
  [DllImport("advapi32.dll")] public static extern void CredFree(IntPtr cred);
  public static string Read(string target) {
    IntPtr p;
    if (!CredRead(target, 1, 0, out p)) throw new Exception("CredRead failed, win32 error " + Marshal.GetLastWin32Error());
    try {
      CREDENTIAL cc = (CREDENTIAL)Marshal.PtrToStructure(p, typeof(CREDENTIAL));
      byte[] b = new byte[cc.CredentialBlobSize];
      Marshal.Copy(cc.CredentialBlob, b, 0, cc.CredentialBlobSize);
      return System.Text.Encoding.UTF8.GetString(b);
    } finally { CredFree(p); }
  }
}
'@
}
[CredHelper]::Read('Termius/localKey')
