"""Failure-only observations of this fixture's four owned service processes.

The enclosing qualification already retains stderr. Keep a bounded projection
there, never export private state or turn an unsuccessful command into a result.
"""
# SPDX-License-Identifier: Apache-2.0 OR MIT
import json
import os
import stat
import sys

LOG_BYTES=8192
LOGS={label:(label+'.stdout',label+'.stderr') for label in (
    'witness-first','witness-reopened','witness-native-service','witness-independent-service')}


def primary_failure():
    error=sys.exception()
    return None if isinstance(error,SystemExit) and error.code in (None,0) else error


def note(primary,value):
    try:primary.add_note('WITNESS_CLI_FAILURE '+json.dumps(value,ensure_ascii=True,sort_keys=True))
    except Exception:pass  # Diagnostics cannot replace the original failure.


class FailureDiagnostics:
    def __init__(self,directory_fd):
        self.directory_fd=directory_fd

    @classmethod
    def pin(cls,root):
        from qperiapt_continuity_reference.private_files import open_directory
        try:return cls(open_directory(root))
        except Exception:return cls(None)

    def close(self):
        descriptor,self.directory_fd=self.directory_fd,None
        if descriptor is not None:
            try:os.close(descriptor)
            except OSError:pass

    def read(self,leaf):
        descriptor=None
        try:
            if self.directory_fd is None:raise ValueError('original fixture directory unavailable')
            if leaf not in tuple(name for names in LOGS.values() for name in names):
                raise ValueError('not a service diagnostic leaf')
            descriptor=os.open(leaf,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,
                               dir_fd=self.directory_fd)
            before=os.fstat(descriptor)
            if not (stat.S_ISREG(before.st_mode) and before.st_uid==os.getuid()
                    and before.st_nlink==1 and before.st_mode&0o022==0):
                raise ValueError('service diagnostic is not an owned regular file')
            data=bytearray()
            while len(data)<=LOG_BYTES:
                part=os.read(descriptor,LOG_BYTES+1-len(data))
                if not part:break
                data.extend(part)
            after=os.fstat(descriptor)
            return dict(text=bytes(data[:LOG_BYTES]).decode('utf-8',errors='replace'),
                        truncated=len(data)>LOG_BYTES,bytes_observed=len(data),
                        changed_during_read=(before.st_size,before.st_mtime_ns,before.st_ctime_ns)
                        !=(after.st_size,after.st_mtime_ns,after.st_ctime_ns))
        except Exception as error:return dict(unavailable=type(error).__name__)
        finally:
            if descriptor is not None:
                try:os.close(descriptor)
                except OSError:pass

    def finish(self,primary,services):
        """Retain pre-cleanup status, use existing stop policy, preserve primary."""
        observations=[]
        try:
            for service in services:
                if service is None:continue
                before=service.process.poll()
                try:
                    if service.result is None:service.stop()
                except BaseException as cleanup:
                    if primary is None:raise
                    note(primary,dict(event='cleanup-failed',label=service.label,
                                      error_type=type(cleanup).__name__))
                if primary is not None and service.label in LOGS:
                    stdout,stderr=LOGS[service.label]
                    observations.append(dict(label=service.label,pid=service.process.pid,
                        exit_before_cleanup=before,exit_after_cleanup=service.process.poll(),
                        stdout=self.read(stdout),stderr=self.read(stderr)))
            if primary is not None:
                note(primary,dict(event='owned-services',primary_error_type=type(primary).__name__,
                                  processes=observations))
        except Exception as diagnostic:
            if primary is None:raise
            note(primary,dict(event='diagnostics-unavailable',error_type=type(diagnostic).__name__))
        finally:self.close()
