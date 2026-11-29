Option Explicit
' UniThreat launcher: starts the windowed app without a console window.
Dim ws, fso, root, pythonw, objExec, line
Set ws = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
root = fso.GetParentFolderName(WScript.ScriptFullName)

pythonw = root & "\.venv\Scripts\pythonw.exe"
If Not fso.FileExists(pythonw) Then
    Set objExec = ws.Exec("cmd /c where pythonw")
    Do While Not objExec.StdOut.AtEndOfStream
        line = Trim(objExec.StdOut.ReadLine())
        If Len(line) > 0 Then
            If fso.FileExists(line) Then
                pythonw = line
                Exit Do
            End If
        End If
    Loop
End If

If Not fso.FileExists(pythonw) Then
    MsgBox "pythonw.exe was not found. Install Python 3.10+ and add it to PATH.", _
           vbExclamation, "UniThreat"
    WScript.Quit 1
End If

ws.CurrentDirectory = root
ws.Run """" & pythonw & """ """ & root & "\scripts\unithreat_app.py""", 0, False
