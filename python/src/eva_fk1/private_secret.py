# SPDX-License-Identifier: Apache-2.0
"""Create a new secret with restrictive permissions before writing its bytes."""
import os
import stat

def _win_file(path, data=None):
    # Import only on Windows. A protected DACL containing exactly the current
    # token user is supplied at creation, then checked on the open handle.
    import ctypes as c
    from ctypes import wintypes as w
    k=c.WinDLL("kernel32",use_last_error=True)
    a=c.WinDLL("advapi32",use_last_error=True)
    P=c.c_void_p
    def bind(lib,name,result,*args):
        fn=getattr(lib,name);fn.restype=result;fn.argtypes=args;return fn
    class SID_AND_ATTRIBUTES(c.Structure):
        _fields_=[("Sid",P),("Attributes",w.DWORD)]
    class TOKEN_USER(c.Structure):
        _fields_=[("User",SID_AND_ATTRIBUTES)]
    class SA(c.Structure):
        _fields_=[("nLength",w.DWORD),("lpSecurityDescriptor",P),("bInheritHandle",w.BOOL)]
    class ACL_SIZE(c.Structure):
        _fields_=[("AceCount",w.DWORD),("AclBytesInUse",w.DWORD),("AclBytesFree",w.DWORD)]
    class ACE_HEADER(c.Structure):
        _fields_=[("AceType",c.c_ubyte),("AceFlags",c.c_ubyte),("AceSize",w.WORD)]
    class ACE(c.Structure):
        _fields_=[("Header",ACE_HEADER),("Mask",w.DWORD),("SidStart",w.DWORD)]
    close=bind(k,"CloseHandle",w.BOOL,w.HANDLE)
    free=bind(k,"LocalFree",P,P)
    process=bind(k,"GetCurrentProcess",w.HANDLE)
    open_token=bind(a,"OpenProcessToken",w.BOOL,w.HANDLE,w.DWORD,c.POINTER(w.HANDLE))
    info=bind(a,"GetTokenInformation",w.BOOL,w.HANDLE,c.c_int,P,w.DWORD,c.POINTER(w.DWORD))
    sid_string=bind(a,"ConvertSidToStringSidW",w.BOOL,P,c.POINTER(P))
    descriptor=bind(a,"ConvertStringSecurityDescriptorToSecurityDescriptorW",w.BOOL,w.LPCWSTR,w.DWORD,c.POINTER(P),c.POINTER(w.DWORD))
    create=bind(k,"CreateFileW",w.HANDLE,w.LPCWSTR,w.DWORD,w.DWORD,c.POINTER(SA),w.DWORD,w.DWORD,w.HANDLE)
    security=bind(a,"GetSecurityInfo",w.DWORD,w.HANDLE,c.c_int,w.DWORD,c.POINTER(P),c.POINTER(P),c.POINTER(P),c.POINTER(P),c.POINTER(P))
    control=bind(a,"GetSecurityDescriptorControl",w.BOOL,P,c.POINTER(w.WORD),c.POINTER(w.DWORD))
    acl_info=bind(a,"GetAclInformation",w.BOOL,P,P,w.DWORD,c.c_int)
    get_ace=bind(a,"GetAce",w.BOOL,P,w.DWORD,c.POINTER(P))
    equal_sid=bind(a,"EqualSid",w.BOOL,P,P)
    write=bind(k,"WriteFile",w.BOOL,w.HANDLE,P,w.DWORD,c.POINTER(w.DWORD),P)
    flush=bind(k,"FlushFileBuffers",w.BOOL,w.HANDLE)
    def checked(ok):
        if not ok:raise c.WinError(c.get_last_error())
    token=w.HANDLE()
    checked(open_token(process(),0x0008,c.byref(token)))  # TOKEN_QUERY
    try:
        size=w.DWORD()
        info(token,1,None,0,c.byref(size))
        if not size.value:raise c.WinError(c.get_last_error())
        buf=c.create_string_buffer(size.value)
        checked(info(token,1,buf,size,c.byref(size)))
        sid=c.cast(buf,c.POINTER(TOKEN_USER)).contents.User.Sid
        sid_text=P()
        checked(sid_string(sid,c.byref(sid_text)))
        try:s=c.wstring_at(sid_text)
        finally:free(sid_text)
        sd=P()
        if data is not None:
            checked(descriptor("O:"+s+"D:P(A;;FA;;;"+s+")",1,c.byref(sd),None))
        try:
            attrs=SA(c.sizeof(SA),sd,False)
            # CREATE_NEW, never alter an existing path or its security.
            handle=create(str(path),0x00020000|(0x40000000 if data is not None else 0),0,c.byref(attrs) if data is not None else None,1 if data is not None else 3,0x80,None)
            if handle==c.c_void_p(-1).value:
                error=c.get_last_error()
                if data is not None and error in (80,183):raise FileExistsError(str(path))
                raise c.WinError(error)
            try:
                owner=P();dacl=P();actual=P()
                err=security(handle,1,5,c.byref(owner),None,c.byref(dacl),None,c.byref(actual))
                if err:raise c.WinError(err)
                try:
                    flags=w.WORD();revision=w.DWORD();counts=ACL_SIZE()
                    checked(control(actual,c.byref(flags),c.byref(revision)))
                    if not owner or not equal_sid(owner,sid) or not dacl or not flags.value&0x1000:
                        raise PermissionError("Secret file owner or protected DACL could not be verified")
                    checked(acl_info(dacl,c.byref(counts),c.sizeof(counts),2))
                    if counts.AceCount!=1:raise PermissionError("Secret file DACL has unexpected entries")
                    aceptr=P();checked(get_ace(dacl,0,c.byref(aceptr)))
                    ace=c.cast(aceptr,c.POINTER(ACE)).contents
                    ace_sid=P(aceptr.value+ACE.SidStart.offset)
                    if ace.Header.AceType!=0 or ace.Header.AceFlags!=0 or ace.Mask!=0x1f01ff or not equal_sid(ace_sid,sid):
                        raise PermissionError("Secret file DACL is not the required current-user-only ACL")
                finally:free(actual)
                if data is not None:
                    count=w.DWORD();payload=c.create_string_buffer(data)
                    checked(write(handle,payload,len(data),c.byref(count),None))
                    if count.value!=len(data):raise OSError("Incomplete secret file write")
                    checked(flush(handle))
            finally:close(handle)
        finally:
            if sd:free(sd)
    finally:close(token)

def verify_new_file(path):
    if os.name=="nt":_win_file(path)
    else:
        mode=os.stat(path,follow_symlinks=False).st_mode
        if not stat.S_ISREG(mode) or stat.S_IMODE(mode)!=0o600:
            raise PermissionError("Secret file is not a regular mode-0600 file")

def create_secret_file(directory,secret):
    from .engine import separate_secret
    p=separate_secret(directory,secret,new=True)
    data=os.urandom(32).hex().encode("ascii")
    if os.name=="nt":
        _win_file(p,data)
    else:
        fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_NOFOLLOW",0),0o600)
        with os.fdopen(fd,"wb") as f:
            if stat.S_IMODE(os.fstat(f.fileno()).st_mode)!=0o600:
                raise PermissionError("New secret file permissions could not be verified")
            f.write(data);f.flush();os.fsync(f.fileno())
    return str(p)
