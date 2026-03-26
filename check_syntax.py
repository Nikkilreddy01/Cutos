import sys

with open("/opt/clif/dashboard/src/app/ai-agents/page.tsx") as f:
    lines = f.readlines()

print("Total lines:", len(lines))

# Check for BOM
if lines[0].startswith('\ufeff'):
    print("WARNING: BOM detected!")

# Check brace depth from function to return
depth = 0
found = False
for i, line in enumerate(lines):
    if "function AIAgentsPage" in line:
        found = True
    if not found:
        continue
    depth += line.count("{") - line.count("}")
    if "return (" in line.strip():
        print(f"return at line {i+1} braceDepth: {depth}")
    if depth <= 0 and found and i > 10:
        print(f"FUNC CLOSED at line {i+1} depth: {depth}: {line[:80].rstrip()}")
        break

# Show lines around 95-105
print("\n--- Lines 95-110 ---")
for i in range(94, min(110, len(lines))):
    print(f"{i+1}: {lines[i].rstrip()}")

# Check for invisible chars
for i, line in enumerate(lines):
    for j, ch in enumerate(line):
        code = ord(ch)
        if code < 32 and code != 9 and code != 10 and code != 13:
            print(f"CONTROL CHAR at line {i+1} col {j+1} code: {code}")
        if code in (0x200B, 0x200C, 0x200D, 0xFEFF, 0x00A0):
            print(f"INVISIBLE CHAR at line {i+1} col {j+1} code: {hex(code)}")

# Check for odd quotes
for i, line in enumerate(lines):
    dq = line.count('"')
    if dq % 2 != 0:
        print(f"ODD QUOTES line {i+1}: {line[:120].rstrip()}")
