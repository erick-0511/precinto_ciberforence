import keys, hashing, merkle, signature, manifest, collector
from pathlib import Path
import getpass
import json
import subprocess
import os
import sys

'''
def caseKeyGeneration()
- Input: None
- Output: None
The function creates the case folder, generates the key pair and saves the case config
'''
def caseKeyGeneration():
    case = {
        "name": input("\nCase name: "),
        "investigator_name": input("Investigator name: "),
        "observations": input("Observations: ")
    }
    
    rootPath = Path.home()/"Precinto"
    casePath = rootPath/case["name"]
    keysPath = casePath/"keys"
    password = getpass.getpass("Password for private key: ")
    
    keys.keyGeneration(keysPath, password)
    print("\nKey pair generated successfully in: ", keysPath)
    
    Path(casePath/"config.json").write_text(json.dumps(case, indent=2, ensure_ascii=False), encoding="utf-8")

'''
def listCases() -> list
- Input: None
- Output: a sorted list of the existing case folders
The function lists the case folders under the base directory
'''    
def listCases() -> list:
    base = Path.home()/"Precinto"
    if not base.exists():
        return []
    return sorted([dir for dir in base.iterdir() if dir.is_dir()])

'''
def selectCase()
- Input: None
- Output: the selected case path, or None if the choice is invalid
The function lists the cases and lets the user select one by number
'''
def selectCase():
    cases = listCases()
    if not cases:
        print("\nThere are no cases")
        return None
    
    print("\nCases:")
    for i, c in enumerate(cases, start=1):
        print(f"{i}. {c.name}")
    selected = input("\nSelect a case (number): ").strip()
    
    if not selected.isdigit():
        print("\nInvalid case")
        return None
    
    index = int(selected)
    if not (1 <= index <= len(cases)):
        print("\nInvalid case. Out of range")
        return None
    return cases[index-1]

'''
def generatePackage()
- Input: None
- Output: None
The function selects a case, updates its config and generates the sealed package
'''
def generatePackage():
    casePath = selectCase()
    if casePath is None:
        return
    
    configPath = casePath/"config.json"
    case = json.loads(configPath.read_text(encoding="utf-8"))
    
    originPath = input("Origin path: ").strip()
    case["origin"] = originPath
    configPath.write_text(json.dumps(case, indent=2, ensure_ascii=False), encoding="utf-8")
    
    privateKeyPath = casePath/"keys"/"privateKey.pem"
    password = getpass.getpass("Private key password: ")
    
    generateManifest = collector.package(originPath, casePath, privateKeyPath, password, case)
    print(f"\nPackage: {generateManifest['total_files']} files\nRoot: {generateManifest['root']}")

'''
def verifyPackage()
- Input: None
- Output: None
The function verifies the authenticity (signature), and integrity (leaves) of a sealed package
'''    
def verifyPackage():
    casePath = selectCase()
    if casePath is None:
        return
    
    publicKeyPath = casePath/"keys"/"publicKey.pem"
    man = manifest.loadManifest(str(casePath/"manifest.json"))
    manifestRoot = manifest.rootManifest(man)
    manifestSignature = manifest.signatureManifest(man)
    
    publicKey = keys.getPublicKey(publicKeyPath)
    verifySignature = signature.verifySignature(publicKey, manifestRoot, manifestSignature)
    
    copyPath = casePath/"copy"
    manifestLeaves = manifest.leavesManifest(man)
    currentLeaves = {}
    for p in sorted(copyPath.rglob("*")):
        if p.is_file() and not p.is_symlink():
            relative = p.relative_to(copyPath).as_posix()
            currentLeaves[relative] = hashing.leafFile(str(p), relative)
    alterations = merkle.identifyAlterations(manifestLeaves, currentLeaves)
    verifyIntegrity = not(alterations["modified"] or alterations["missing"] or alterations["added"])
    
    print("\nAuthenticity (signature): ", "Valid signature" if verifySignature else "Invalid signature")
    print("Integrity (Leaves): ", "Intact files" if verifyIntegrity else "Modified files")
    if not verifyIntegrity:
        if alterations["modified"]: print("Modified: ", alterations["modified"])
        if alterations["missing"]: print("Missing: ", alterations["missing"])
        if alterations["added"]: print("Added: ", alterations["added"])
    print("Valid package" if (verifyIntegrity and verifySignature) else "Invalid package")

if __name__ == "__main__":
    while True:
        print("\n\t\t===== PRECINTO =====")
        print("1. Key generation\n2. Generate package\n3. Verify package\n4. Clear CLI\n5. Exit")
        try:
            option = int(input("\nSelect an option: "))
            match option:
                case 1:
                    caseKeyGeneration()
                case 2:
                    generatePackage()
                case 3:
                    verifyPackage()
                case 4:
                    subprocess.run("cls" if os.name=="nt" else "clear", shell=True)
                case 5:
                    sys.exit(0)
                case _:
                    print("Invalid option")
        except ValueError as e:
            print(e)
        except Exception as e:
            print("Error: ", e)