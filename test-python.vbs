Dim WshShell, oExec
Set WshShell = CreateObject("WScript.Shell")
Set oExec = WshShell.Exec("where python")
Dim out, err
out = ""
Do While Not oExec.StdOut.AtEndOfStream
    out = out & oExec.StdOut.ReadLine() & vbCrLf
Loop
Do While Not oExec.StdErr.AtEndOfStream
    out = out & "[ERR] " & oExec.StdErr.ReadLine() & vbCrLf
Loop

Set oExec2 = WshShell.Exec("python --version")
Dim out2
out2 = ""
Do While Not oExec2.StdOut.AtEndOfStream
    out2 = out2 & oExec2.StdOut.ReadLine() & vbCrLf
Loop
Do While Not oExec2.StdErr.AtEndOfStream
    out2 = out2 & oExec2.StdErr.ReadLine() & vbCrLf
Loop

Dim fso, f
Set fso = CreateObject("Scripting.FileSystemObject")
Set f = fso.CreateTextFile("C:\Users\S.RM\OneDrive\Desktop\sec-agent\python-test.txt", True)
f.Write("where python: " & out & vbCrLf & "version: " & out2)
f.Close
