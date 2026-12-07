import hashlib

'''
def node(left: bytes, right: bytes) -> bytes
- Input: left a child digest, right a child digest
- Output: the internal node digest
The function computes an internal node as SHA-256(0x01 + left + right)
'''
def node(left: bytes, right: bytes) -> bytes:
    h = hashlib.sha256()
    h.update(b"\x01")
    h.update(left)
    h.update(right)
    return h.digest()

'''
def merkleTree(leaves: list) -> list
- Input: leaves a list of leaf digest
- Output: a list of levels, where levels[0] are the leaves and [-1][0] is the root
The function builds the Merkle tree bottom-up, promoting the odd node each level
'''
def merkleTree(leaves: list) -> list:
    if not leaves:
        raise ValueError("\nError: The Merkle tree hasn't been built")
    levels = [list(leaves)]
    current = levels[0]
    while len(current)>1:
        next = []
        for i in range(0, len(current), 2):
            if i+1 < len(current):
                next.append(node(current[i], current[i+1]))
            else:
                next.append(current[i])
        levels.append(next)
        current = next
    return levels

'''
def root(leaves: list) -> bytes
- Input: leaves a list of leaf digest
- Output: the Merkle root
The function returns the root of the tree built from the leaves
'''
def root(leaves: list) -> bytes:
    return merkleTree(leaves)[-1][0]

'''
def inclusionTest(levels: list, index: int) -> list
- Input: levels the list of tree levels, index the position of the leaf
- Output: a list of (side, siblingDigest) pairs
The function builds the inclusion proof of a leaf
'''
def inclusionTest(levels: list, index: int) -> list:
    test = []
    for level in levels[:-1]:
        if index%2 == 0:
            sibling, side = index+1, "R"
        else:
            sibling, side = index-1, "L"
        if sibling<len(level):
            test.append((side, level[sibling]))
        index//=2
    return test

'''
def verifyTest(leaf: bytes, test: list, root: bytes) -> bool
- Input: leaf a leaf digest, test the audit path, root the expected root
- Output: True if the leaf belongs to the tree, False otherwise
The function rebuilds the root from a leaf and its audit path and compares it with the expected root
'''
def verifyTest(leaf: bytes, test: list, root: bytes) -> bool:
    current = leaf
    for side, sibling in test:
        current = node(current, sibling) if side == "R" else node (sibling, current)
    return current == root

'''
def identifyAlterations(manifestLeaves: dict, currentLeaves: dict) -> dict
- Input: manifestLeaves the leaves sorstored in the manifest, currentLeaves the leaves recomputed from the copy
- Output: a dict with the modified, missing and added files
The function compares both sets of leaves and locates which files changed, are missing or were added
'''
def identifyAlterations(manifestLeaves: dict, currentLeaves: dict) -> dict:
    path_m, path_a = set(manifestLeaves), set(currentLeaves)
    return {
        "modified": sorted(r for r in (path_m & path_a) if manifestLeaves[r] != currentLeaves[r]),
        "missing": sorted(path_m - path_a),
        "added": sorted(path_a - path_m)
    }