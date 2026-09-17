#!/usr/bin/env python3
import os
import re
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
JS_DIR = os.path.join(BASE_DIR, 'js')
INDEX_HTML = os.path.join(BASE_DIR, 'index.html')

expected_js_files = [
    'utils.js',
    'patterns.js',
    'personal-info.js',
    'entropy.js',
    'analyzer.js',
    'breach.js',
    'generator.js',
    'passphrase.js',
    'phonetic.js',
    'comparison.js',
    'export.js',
    'ui.js',
    'chatbot.js',
    'app.js'
]

print("==================================================")
print("  PassRate Structural Integrity & Audit Verifier")
print("==================================================\n")

errors = []

# 1. Check file existence
for f in expected_js_files:
    full_path = os.path.join(JS_DIR, f)
    if os.path.exists(full_path):
        size = os.path.getsize(full_path)
        print(f"  ✓ {f} exists ({size} bytes)")
    else:
        errors.append(f"Missing file: {f}")
        print(f"  ❌ Missing file: {f}")

# 2. Check index.html script tag
if os.path.exists(INDEX_HTML):
    with open(INDEX_HTML, 'r', encoding='utf-8') as hf:
        content = hf.read()
    
    if '<script src="js/app.js"></script>' in content or '<script type="module" src="js/app.js"></script>' in content:
        print("  ✓ index.html references js/app.js entry point correctly")
    else:
        errors.append("index.html missing script tag")
        print("  ❌ index.html missing script tag")

    # Check no legacy inline onclick or oninput remain
    onclicks = re.findall(r'onclick="[^"]*"', content)
    oninputs = re.findall(r'oninput="[^"]*"', content)
    
    if len(onclicks) == 0:
        print("  ✓ 0 inline onclick handlers remain in index.html")
    else:
        errors.append(f"Found {len(onclicks)} legacy onclick handlers in index.html")
        print(f"  ❌ Found {len(onclicks)} legacy onclick handlers")

    if len(oninputs) == 0:
        print("  ✓ 0 inline oninput handlers remain in index.html")
    else:
        errors.append(f"Found {len(oninputs)} legacy oninput handlers in index.html")
        print(f"  ❌ Found {len(oninputs)} legacy oninput handlers")

print("\n==================================================")
if not errors:
    print("  ALL STRUCTURAL CHECKS PASSED PERFECTLY!")
    print("==================================================\n")
    sys.exit(0)
else:
    print(f"  FAILED WITH {len(errors)} ERRORS!")
    print("==================================================\n")
    sys.exit(1)
