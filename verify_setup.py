# save as verify_setup.py
import sys
import subprocess

checks = {
    "Python": "python --version",
    "Java": "java -version",
    "Elasticsearch": "curl http://localhost:9200"
}

print("🔍 Verifying BlueSentinel Setup...\n")

for name, cmd in checks.items():
    try:
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        if result.returncode == 0 or "version" in result.stderr.lower():
            print(f"✅ {name}: OK")
        else:
            print(f"❌ {name}: FAILED")
    except Exception as e:
        print(f"❌ {name}: ERROR - {e}")

print("\n🎯 Setup verification complete!")