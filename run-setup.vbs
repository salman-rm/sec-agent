Dim WshShell, oExec
Set WshShell = CreateObject("WScript.Shell")
WshShell.CurrentDirectory = "C:\Users\S.RM\OneDrive\Desktop\sec-agent"
Set oExec = WshShell.Exec("python setup-workstation.py")
Dim output
output = ""
Do While Not oExec.StdOut.AtEndOfStream
    output = output & oExec.StdOut.ReadLine() & vbCrLf
Loop
Do While Not oExec.StdErr.AtEndOfStream
    output = output & "[ERR] " & oExec.StdErr.ReadLine() & vbCrLf
Loop
Dim fso, f
Set fso = CreateObject("Scripting.FileSystemObject")
Set f = fso.CreateTextFile("C:\Users\S.RM\OneDrive\Desktop\sec-agent\setup-output.txt", True)
f.Write(output)
f.Close
MsgBox "Done! Output:" & vbCrLf & output, 0, "Workstation Setup"
