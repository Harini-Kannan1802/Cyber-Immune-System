"""
Pure Python fallback hook for SQLAlchemy on systems where WDAC/AppLocker blocks compiled .pyd extensions.
"""
import sys
import importlib.util
import os

class PurePythonSqlAlchemyHook:
    def find_spec(self, fullname, path, target=None):
        if '_cy' in fullname and ('sqlalchemy' in fullname):
            for p in path or []:
                py_file = os.path.join(p, fullname.split('.')[-1] + '.py')
                if os.path.isfile(py_file):
                    return importlib.util.spec_from_file_location(fullname, py_file)
        return None

# Install hook if not already present
if not any(isinstance(h, PurePythonSqlAlchemyHook) for h in sys.meta_path):
    sys.meta_path.insert(0, PurePythonSqlAlchemyHook())
