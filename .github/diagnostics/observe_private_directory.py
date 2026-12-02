"""Add failure labels to copies of the authenticated Windows installation probe."""
import hashlib
from pathlib import Path
import sys

def change(s, old, new):
    if s.count(old) != 1:
        raise ValueError(old)
    return s.replace(old, new)

def observe(path):
    s = path.read_text()
    s = change(s, '#include <aclapi.h>', '''#include <aclapi.h>
#include <stdio.h>
static inline void qpc_directory_observation(const char *gate, DWORD value, DWORD detail) {
    DWORD saved=GetLastError();
    fprintf(stderr,"DIRECTORY_CHECK gate=%s result=%lu detail=%lu errno=%lu\\n",
            gate,(unsigned long)value,(unsigned long)detail,(unsigned long)saved);
    SetLastError(saved);
}
#define QPC_DIAG_BAD(expr,gate) ((expr) ? (qpc_directory_observation(gate,0,0),1) : 0)''')
    s = change(s, 'if(qpc_file_current_user(&user)) return -1;',
               'if(QPC_DIAG_BAD(qpc_file_current_user(&user),"token")) return -1;')
    s = change(s, 'int ok=error==ERROR_SUCCESS && descriptor && owner && acl;',
               'int ok=error==ERROR_SUCCESS && descriptor && owner && acl; if(!ok) qpc_directory_observation("security-descriptor",error,(DWORD)(descriptor!=NULL));')
    s = change(s, 'IsValidSecurityDescriptor(descriptor) && IsValidSid(owner) && EqualSid(owner,user.sid) && IsValidAcl(acl);',
               '!QPC_DIAG_BAD(!IsValidSecurityDescriptor(descriptor),"invalid-descriptor") && !QPC_DIAG_BAD(!IsValidSid(owner),"owner-sid") && !QPC_DIAG_BAD(!EqualSid(owner,user.sid),"owner-mismatch") && !QPC_DIAG_BAD(!IsValidAcl(acl),"invalid-acl");')
    s = change(s, 'if(descriptor && LocalFree(descriptor)!=NULL) ok=0;',
               'if(!ok) qpc_directory_observation("private-validation",error,0);\n    if(descriptor && LocalFree(descriptor)!=NULL) { qpc_directory_observation("free-security",0,0); ok=0; }')
    s = change(s, 'if(GetFileType(handle)!=FILE_TYPE_DISK || !GetFileInformationByHandle(handle,info)\n       || (info->dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)\n       || !!(info->dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=directory\n       || (!directory && info->nNumberOfLinks!=1))',
        'if(QPC_DIAG_BAD(GetFileType(handle)!=FILE_TYPE_DISK,"file-type") || QPC_DIAG_BAD(!GetFileInformationByHandle(handle,info),"file-information")\n       || QPC_DIAG_BAD(info->dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT,"reparse")\n       || QPC_DIAG_BAD(!!(info->dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=directory,"directory-type")\n       || QPC_DIAG_BAD(!directory && info->nNumberOfLinks!=1,"link-count"))')
    lo=s.index('static inline HANDLE qpc_file_directory('); hi=s.index('static inline HANDLE qpc_file_create(',lo)
    opening=change(s[:lo], 'DWORD error=RtlNtStatusToDosError(status!=0 ? status : completion.Status);',
        'DWORD error=RtlNtStatusToDosError(status!=0 ? status : completion.Status); qpc_directory_observation("relative-open",(DWORD)status,(DWORD)completion.Status);')
    sec=s[lo:hi]
    for old,new in [
        ('if(!bytes || bytes>32766)','if(QPC_DIAG_BAD(!bytes || bytes>32766,"input-size"))'),
        ('if(length<=0)','if(QPC_DIAG_BAD(length<=0,"utf8-count"))'),
        ('if(!wide)','if(QPC_DIAG_BAD(!wide,"allocate"))'),
        ('if(drive!=DRIVE_FIXED && drive!=DRIVE_REMOVABLE && drive!=DRIVE_RAMDISK) goto done;',
         'if(drive!=DRIVE_FIXED && drive!=DRIVE_REMOVABLE && drive!=DRIVE_RAMDISK) { qpc_directory_observation("drive-kind",drive,0); goto done; }'),
        ('if(directory==INVALID_HANDLE_VALUE) goto done;','if(QPC_DIAG_BAD(directory==INVALID_HANDLE_VALUE,"drive-open")) goto done;'),
        ('|| !GetVolumeInformationByHandleW(directory,NULL,0,NULL,NULL,&flags,filesystem,64)\n       || wcscmp(filesystem,L"NTFS") || !(flags&FILE_PERSISTENT_ACLS)',
         '|| QPC_DIAG_BAD(!GetVolumeInformationByHandleW(directory,NULL,0,NULL,NULL,&flags,filesystem,64),"volume-query")\n       || QPC_DIAG_BAD(wcscmp(filesystem,L"NTFS"),"volume-type") || QPC_DIAG_BAD(!(flags&FILE_PERSISTENT_ACLS),"volume-acls")'),
        ('if(child==INVALID_HANDLE_VALUE) goto done;','if(child==INVALID_HANDLE_VALUE) { qpc_directory_observation("child-open",(DWORD)start,(DWORD)last); goto done; }'),
        ('if(!closed || qpc_file_information(child,1,&info)) goto failed;',
         'if(QPC_DIAG_BAD(!closed,"parent-close") || qpc_file_information(child,1,&info)) { qpc_directory_observation("child-info",(DWORD)start,(DWORD)last); goto failed; }'),
        ('if(qpc_file_private(directory)) goto failed;', 'if(QPC_DIAG_BAD(qpc_file_private(directory),"private-root")) goto failed;'),
    ]:
        sec=change(sec,old,new)
    path.write_text(opening+sec+s[hi:])

def prepare():
    d=Path('artifact/continuity_windows_consume.py')
    s=d.read_text()
    pos="        platform_test = controls / 'consumer-platform-test.exe'"
    # Only the Windows publication probe is built with the observed header.
    # Other public clients and original unpacked inputs are the original bytes.
    block="""        observed_client = controls / 'observed-publication'
        observed_client.mkdir()
        for name in ('private_files_windows.h','windows_publication_probe.c','consumer_entry.h'):
            shutil.copyfile(client_source / name, observed_client / name)
        import runpy
        observe = runpy.run_path(str(Path(__file__).parent.parent / 'target/observe_private_directory.py'))['observe']
        observe(observed_client / 'private_files_windows.h')
"""
    s=change(s,pos,block+pos)
    s=change(s,"str(client_source / 'windows_publication_probe.c')","str(observed_client / 'windows_publication_probe.c')")
    s=change(s,"        require(code == 0, f'{label} failed ({code}); see retained command streams')",
        """        if label.endswith('-publication-probe') and code:
            diagnostics = prefix.with_suffix('.stderr').read_text(encoding='utf-8')
            for line in diagnostics.splitlines():
                if line.startswith('DIRECTORY_CHECK ') and len(line)<180:print(line, flush=True)
        require(code == 0, f'{label} failed ({code}); see retained command streams')""")
    d.write_text(s)

if __name__=="__main__":
    if sys.argv[1:]==['--prepare']:prepare()
    elif len(sys.argv)==2:observe(Path(sys.argv[1]))
    else:raise ValueError("invalid diagnostic invocation")
