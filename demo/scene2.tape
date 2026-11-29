# Demo v2, scene 2: an injection no detector catches, stopped by the Rule of Two.
# Rendered on Ubuntu by .github/workflows/demo-gif.yml:  vhs demo/scene2.tape  ->  docs/assets/scene2-rule-of-two.gif
Output docs/assets/scene2-rule-of-two.gif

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

Type "uv run python demo/scenes.py --scene 2 --pause" Sleep 700ms Enter
Sleep 3s
Enter Sleep 4s
Enter Sleep 4s
Enter Sleep 4s
Enter Sleep 4s
Enter Sleep 4s
Sleep 4s
