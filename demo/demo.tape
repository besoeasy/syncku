# Records the README demo GIF.
# Requires: vhs, ttyd, ffmpeg, and syncku on PATH.
# Run from the repository root: vhs demo/demo.tape
Output docs/demo.gif

Set Shell "bash"
Set FontFamily "JetBrains Mono"
Set FontSize 16
Set Width 1200
Set Height 620
Set Padding 24
Set Theme "Catppuccin Mocha"
Set TypingSpeed 35ms

Hide
Type "cd /tmp/opencode && rm -rf notes laptop && mkdir -p notes && export PS1='❯ ' && clear"
Enter
Show

Type "# 1. create a shared identity for the folder"
Enter
Type "syncku --init notes"
Enter
Sleep 3s

Type "# 2. add some files"
Enter
Type "echo 'remember the milk' > notes/todo.txt"
Enter
Type "mkdir notes/sub && echo '# project ideas' > notes/sub/ideas.md"
Enter
Sleep 1500ms

Type "# 3. sync: publish encrypted chunks to the relay"
Enter
Type "syncku notes --idle-timeout 5"
Enter
Sleep 13s

Type "# 4. on another machine: copy syncku.json and run syncku"
Enter
Type "mkdir laptop && cp notes/syncku.json laptop/"
Enter
Type "syncku laptop --idle-timeout 5"
Enter
Sleep 13s

Type "# 5. the folder is mirrored"
Enter
Type "diff -r notes laptop -x syncku.json -x .syncku && echo IDENTICAL"
Enter
Sleep 3s
