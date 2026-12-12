"""Failure-only observations of fixed, owned fixture service processes.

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
PROFILES={
    'witness':LOGS,
    'roster':{label:(label+'.stdout',label+'.stderr') for label in (
        'witness-first','witness-reopened','survivor-first','survivor-after-add',
        'survivor-after-replacement','peer-receiver')},
    'replacement':{label:(label+'.stdout',label+'.stderr') for label in (
        'witness-first','witness-reopened','old-native-service','new-native-service',
        'new-native-service-reopened','new-independent-service')},
}


def primary_failure():
    error=sys.exception()
    return None if isinstance(error,SystemExit) and error.code in (None,0) else error


def note(primary,value):
    try:primary.add_note('WITNESS_CLI_FAILURE '+json.dumps(value,ensure_ascii=True,sort_keys=True))
    except Exception:pass  # Diagnostics cannot replace the original failure.


class FailureDiagnostics:
    def __init__(self,directory_fd,profile='witness'):
        self.directory_fd=directory_fd
        self.logs=PROFILES[profile]

    @classmethod
    def pin(cls,root,profile='witness'):
        from qperiapt_continuity_reference.private_files import open_directory
        if profile not in PROFILES:raise ValueError('unknown fixture diagnostic profile')
        try:return cls(open_directory(root),profile)
        except Exception:return cls(None,profile)

    def close(self):
        descriptor,self.directory_fd=self.directory_fd,None
        if descriptor is not None:
            try:os.close(descriptor)
            except OSError:pass

    def read(self,leaf):
        descriptor=None
        try:
            if self.directory_fd is None:raise ValueError('original fixture directory unavailable')
            if leaf not in tuple(name for names in self.logs.values() for name in names):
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

    def before_cleanup(self,primary,services):
        """Observe only; the caller retains its original cleanup order and policy."""
        observed=[]
        if primary is None:return observed
        try:
            for service in services:
                if service is not None and service.label in self.logs:
                    observed.append((service.label,service.process,service.process.poll()))
        except Exception as error:
            note(primary,dict(event='diagnostics-unavailable',error_type=type(error).__name__))
        return observed

    def after_cleanup(self,primary,observed):
        try:
            if primary is not None:
                processes=[]
                for label,process,before in observed:
                    stdout,stderr=self.logs[label]
                    processes.append(dict(label=label,pid=process.pid,
                        exit_before_cleanup=before,exit_after_cleanup=process.poll(),
                        stdout=self.read(stdout),stderr=self.read(stderr)))
                note(primary,dict(event='owned-services',primary_error_type=type(primary).__name__,
                                  processes=processes))
        except Exception as error:
            if primary is not None:
                note(primary,dict(event='diagnostics-unavailable',error_type=type(error).__name__))
        finally:self.close()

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
                if primary is not None and service.label in self.logs:
                    stdout,stderr=self.logs[service.label]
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
