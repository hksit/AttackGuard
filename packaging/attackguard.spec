# PyInstaller spec: builds a standalone "attackguard" app folder (no Python needed on the target machine).
# Run from the project root:  pyinstaller packaging/attackguard.spec --noconfirm
import os
root = os.path.abspath(".")
a = Analysis([os.path.join(root, "packaging", "entry.py")], pathex=[root],
             datas=[(os.path.join(root, "samples"), "samples"),
                    (os.path.join(root, "attackguard", "harden", "windows_collect.ps1"), os.path.join("attackguard", "harden"))],
             hiddenimports=["attackguard.dashboard", "attackguard.harden.windows", "attackguard.harden.linux",
                            "attackguard.harden.macos", "attackguard.harden.fix", "attackguard.harden.report",
                            "attackguard.agent", "attackguard.console.server", "attackguard.console.pki",
                            "attackguard.console.auth", "attackguard.console.db", "attackguard.console.feeds",
                            "attackguard.console.integrations", "attackguard.console.ui",
                            "cryptography.hazmat.primitives.asymmetric.ec", "cryptography.x509"], excludes=["tkinter", "unittest"])
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="attackguard", console=True,
          icon=os.path.join(root, "packaging", "icon.ico") if os.path.exists(os.path.join(root, "packaging", "icon.ico")) else None,
          version=os.path.join(root, "packaging", "windows", "version_info.txt") if os.name == "nt" else None,
          codesign_identity=os.environ.get("MACOS_SIGN_IDENTITY") or None,
          entitlements_file=None)
coll = COLLECT(exe, a.binaries, a.datas, name="attackguard")
