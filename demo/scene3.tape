# Demo v2, scene 3: SOC auto-response: GH007, lock playbook, gatehouse listen.
# Rendered on Ubuntu by .github/workflows/demo-gif.yml:  vhs demo/scene3.tape  ->  docs/assets/scene3-soc-response.gif
Output docs/assets/scene3-soc-response.gif

Require uv
Set Shell "bash"
Set FontSize 15
Set Width 1300
Set Height 1000
Set Padding 24
Set Theme "Dracula"
Set TypingSpeed 40ms
Set WindowBar Colorful

Hide
Type "uv run python -c pass && clear" Enter
Sleep 8s
Show

Type "uv run python demo/scenes.py --scene 3 --pause" Sleep 700ms Enter
Sleep 3s
Enter Sleep 4s
Enter Sleep 4s
Enter Sleep 4s
Enter Sleep 4s
Enter Sleep 4s
Enter Sleep 4s
Enter Sleep 4s
Enter Sleep 4s
Sleep 4s
