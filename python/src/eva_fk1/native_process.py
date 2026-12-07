# SPDX-License-Identifier: Apache-2.0
"""Explicit external native process launch environment for the bundled UI."""
import os
import subprocess

def options(kwargs):
    env=os.environ.copy()
    if os.name=="posix":
        original=env.pop("LD_LIBRARY_PATH_ORIG",None)
        if original is None:env.pop("LD_LIBRARY_PATH",None)
        else:env["LD_LIBRARY_PATH"]=original
    kwargs.setdefault("env",env)
    if os.name=="nt":kwargs["creationflags"]=kwargs.get("creationflags",0)|subprocess.CREATE_NO_WINDOW
    return kwargs

def run(*args,**kwargs):return subprocess.run(*args,**options(kwargs))
def popen(*args,**kwargs):return subprocess.Popen(*args,**options(kwargs))
