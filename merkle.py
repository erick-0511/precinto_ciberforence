import hashlib

def node(left: bytes, right: bytes) -> bytes:
    h = hashlib.sha256()
    h.update(b"\x01")
    h.update(left)
    h.update(right)
    return h.digest()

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

def root(leaves: list) -> bytes:
    return merkleTree(leaves)[-1][0]

def inclusionTest(levels: list, index: int) -> list:
    test = []
    for level in levels[:-1]:
        if index%2 == 0:
            brother, side = index+1, "R"
        else:
            brother, side = index-1, "L"
        if brother<len(level):
            test.append((side, level[brother]))
        index//=2
    return test

def verifyTest(leaf: bytes, test: list, root: bytes) -> bool:
    current = leaf
    for side, brother in test:
        current = node(current, brother) if side == "R" else node (brother, current)
    return current == root

def identifyAlterations(manifestLeaves: dict, currentLeaves: dict) -> dict:
    path_m, path_a = set(manifestLeaves), set(currentLeaves)
    return {
        "modified": sorted(r for r in (path_m & path_a) if manifestLeaves[r] != currentLeaves[r]),
        "missing": sorted(path_m - path_a),
        "aggregates": sorted(path_a - path_m)
    }