# Scene 3: SOC auto-response (GH007, lock playbook, gatehouse listen).
# Rendered on Ubuntu by .github/workflows/demo-gif.yml:  vhs demo/scene3.tape  ->  docs/assets/scene3-soc-response.gif
# The first frame is the finished run (the block in red), held for 7 s, so a static
# preview or a two-second glance shows the outcome; then the story replays step by step.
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

# Warm up uv, then run the whole demo while hidden: the GIF opens on its result.
Hide
Type "uv run python -c pass && clear" Enter
Sleep 8s
Type "uv run python demo/scenes.py --scene 3" Enter
Wait+Screen@120s /state and events/
Show
Sleep 7s

# Replay, step by step.
Hide
Type "clear" Enter
Sleep 500ms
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
