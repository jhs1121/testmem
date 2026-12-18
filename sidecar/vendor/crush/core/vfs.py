# Minimal MacDFIR vendor stub; Realm logical extraction uses bytes-only APIs.
class VFSNode:
    def __init__(self, path: str = "", size: int = 0):
        self.path = path; self.size = size
class VFS: pass
