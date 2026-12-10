#!/usr/bin/env python3
"""Actual public desktop components and LaunchServices on opted-in disposable Macs."""
import ctypes
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import sys
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request

from macos_installer import BUNDLE_NAME,digest,require
from macos_deployment import PACKAGE_ID,INCOMING,inspect_deployment,verify_deployment_bundle
from macos_desktop import DESKTOP_ID,ROOT,BINARY,record_name,package_id,component_name,validate_record,verify_bundle,inspect_component
from macos_package_archive import flat_members,cpio,inflate
from macos_product_recovery import receipt_version_fixture
from macos_product import component_inputs,product_name,inspect_product,product_installer_observation,product_install_log_window

REPO=Path(__file__).resolve().parent.parent
spec=importlib.util.spec_from_file_location("accessweaver_desktop_fixture_support",Path(__file__).with_name("test-macos-installer-lifecycle.py"))
support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
no_alias=support.no_alias

def run(args,env,timeout=120,codes=(0,)):
    result,elapsed=support.run(args,env,timeout,codes=tuple(range(256)))
    if result.returncode not in codes:
        diagnostic=(result.stdout+result.stderr)[-8000:].decode("utf-8",errors="replace")
        if env.get("HOME"):diagnostic=diagnostic.replace(str(Path(env["HOME"]).parent),"[owned-capsule]")
        print("Native desktop command failed: "+Path(args[0]).name+"\n"+diagnostic,flush=True)
    require(result.returncode in codes,"Unexpected native desktop command exit")
    return result,elapsed
AUTHORITY=Path("/Library/Application Support/AccessWeaver");INPUT=Path(INCOMING);DESKTOP=Path(ROOT);APP=Path("/Applications")/BUNDLE_NAME
VERSIONS=("0.1.0-alpha","0.1.1-alpha");RECEIPTS=Path("/private/var/db/receipts")


def root_regular(path,limit):
    no_alias(path);info=path.stat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_gid==0 and info.st_nlink==1 and info.st_size<=limit,"Unexpected owned desktop regular file")
    return path.read_bytes()


def main(product_mode=False):
    require(support.platform.system()=="Darwin" and os.geteuid()!=0,"Native ordinary-user desktop driver required")
    require(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and os.environ.get("GITHUB_REPOSITORY")=="Yunushan/accessweaver" and os.environ.get("ACCESSWEAVER_DISPOSABLE_MACOS_PRODUCT_PACKAGE_TEST" if product_mode else "ACCESSWEAVER_DISPOSABLE_MACOS_DESKTOP_PACKAGE_TEST")=="1","Explicit disposable desktop opt-in required")
    if product_mode:require(os.environ.get("ACCESSWEAVER_DISPOSABLE_MACOS_PRODUCT_RECOVERY_TEST")=="1","Explicit disposable product write-fault opt-in required")
    source=os.environ.get("GITHUB_SHA","");arch=os.environ.get("ACCESSWEAVER_MACOS_INSTALLER_ARCH","")
    require(re.fullmatch("[a-f0-9]{40}",source) is not None and arch in ("amd64","arm64"),"Missing native desktop source/architecture")
    run_attempt=os.environ.get("GITHUB_RUN_ATTEMPT","")
    require(re.fullmatch(r"[1-9][0-9]{0,19}",run_attempt) is not None,"Missing native desktop run attempt")
    require(subprocess.check_output(["git","rev-parse","HEAD"],cwd=REPO,text=True).strip()==source and not subprocess.check_output(["git","status","--porcelain","--untracked-files=no"],cwd=REPO).strip(),"Clean exact-source checkout required")
    base=REPO/"build/macos-deployment-checks"/arch;core={};desktop={};receipt_ids={PACKAGE_ID,DESKTOP_ID}
    for version in VERSIONS:
        output=base/version;identity=json.loads((output/"BUILD-INFO.json").read_bytes());report=json.loads((output/"compiler-artifact.json").read_bytes())
        require(identity["commit"]==source and identity["arch"]==arch and identity["version"]==version and identity["sourceState"]=="clean","Core source/build differs")
        package=output/("accessweaver-"+version+"-darwin-"+arch+"-deployment-experimental.pkg");encoded=(output/"INSTALL-MANIFEST.json").read_bytes()
        require(inspect_deployment(package.read_bytes(),encoded,identity,json.loads((output/"SCRIPT-MANIFEST.json").read_bytes()))==report["archiveInspection"],"Core package changed")
        core[version]={"identity":identity,"report":report,"package":package,"manifest":json.loads(encoded),"manifestBytes":encoded}
        output=base/"desktop"/version;record=(output/"DESKTOP-RECORD.json").read_bytes();registration=validate_record(record,identity);compiler=json.loads((output/"compiler-artifact.json").read_bytes())
        require(compiler["sourceCommit"]==source and compiler["build"]==identity and compiler["recordSHA256"]==digest(record),"Public desktop construction identity differs")
        components={}
        for role in ("metadata","application"):
            package=output/component_name(version,arch,role);item=next(v for v in compiler["components"] if v["component"]==role)
            require(inspect_component(package.read_bytes(),record,identity,role,json.loads((output/(role+"-SCRIPT-MANIFEST.json")).read_bytes()),item["scriptArchiveOwner"])==item["archiveInspection"],"Public component changed")
            components[role]={"package":package,"sha256":digest(package.read_bytes())};receipt_ids.add(package_id(role,record))
        desktop[version]={"record":record,"registration":registration,"components":components}
    products={}
    if product_mode:
        for version in VERSIONS:
            output=base/"product"/version;package=output/product_name(version,arch);raw=package.read_bytes();compiler=json.loads((output/"compiler-artifact.json").read_bytes());inputs=component_inputs(version,arch,desktop[version]["record"])
            coordinated=base/"product-components"/version;construction=json.loads((coordinated/"compiler-artifact.json").read_bytes())
            item=construction["components"][0];application=coordinated/component_name(version,arch,"application",product=True);application_raw=application.read_bytes()
            require(construction["sourceCommit"]==source and construction["build"]==core[version]["identity"] and construction["recordSHA256"]==digest(desktop[version]["record"]) and construction["productCoordination"] is True and construction["coreIdentity"]=={"version":version,"manifestSHA256":core[version]["report"]["manifestSHA256"],"payloadSHA256":core[version]["report"]["payloadSHA256"]},"Product coordinator binding differs")
            require(item["component"]=="application" and item["helperBuildMetadata"]["Path"]=="github.com/Yunushan/accessweaver/cmd/accessweaver-product-installer" and item["archiveInspection"]==inspect_component(application_raw,desktop[version]["record"],core[version]["identity"],"application",json.loads((coordinated/"application-SCRIPT-MANIFEST.json").read_bytes()),item["scriptArchiveOwner"]),"Product application component changed")
            packages={name:(core[version]["package"].read_bytes() if role=="core" else application_raw if role=="application" else desktop[version]["components"][role]["package"].read_bytes()) for role,_,name in inputs}
            inspected=inspect_product(raw,version,arch,inputs,packages)
            require(compiler["sourceCommit"]==source and compiler["build"]==core[version]["identity"] and compiler["productSHA256"]==digest(raw) and compiler["archiveInspection"]==inspected and compiler["actualExpandedPayloadAndScriptsVerified"] is True and compiler["productGraphSchemaValidated"] is True,"Product changed after native construction")
            products[version]={"package":package,"sha256":digest(raw),"helperSHA256":item["archiveInspection"]["helperSHA256"],"helperBytes":cpio(inflate(flat_members(application_raw)["Scripts"],32<<20,31))["postinstall"]["data"]}
    receipt_paths=[RECEIPTS/(identifier+suffix) for identifier in sorted(receipt_ids) for suffix in (".plist",".bom")]
    for path in (AUTHORITY,INPUT,DESKTOP,APP,Path("/Library/Preferences/AccessWeaver"),*receipt_paths,*support.RECEIPTS):
        no_alias(path);require(not path.exists(),"Existing public/core/managed state must never become a fixture")
    temporary=Path(os.environ["RUNNER_TEMP"]);no_alias(temporary)
    capsule=Path(tempfile.mkdtemp(prefix="accessweaver-desktop-package-",dir=temporary));user=capsule/"user";user.mkdir();tmp=capsule/"tmp";tmp.mkdir()
    env={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","HOME":str(user),"TMPDIR":str(tmp),"LANG":"C","LC_ALL":"C","TZ":"UTC","ACCESSWEAVER_NO_BROWSER":"1","ACCESSWEAVER_HOME":str(user/"Library/Application Support/AccessWeaver")}
    installer_logging=None
    if product_mode:
        help_result,_=run(["/usr/sbin/installer","-help"],env,30,codes=tuple(range(256)))
        help_bytes=help_result.stdout+help_result.stderr
        require(re.search(rb"(?<![A-Za-z0-9_-])-dumplog(?![A-Za-z0-9_-])",help_bytes) is not None,"Native Installer does not advertise scoped logging")
        installer_logging={"option":"-dumplog","nativeHelpSHA256":digest(help_bytes),"nativeHelpBytes":len(help_bytes),"nativeHelpExitCode":help_result.returncode}
    marker=user/"preserve";marker.write_bytes(b"unrelated public desktop fixture data");marker_hash=digest(marker.read_bytes())
    parent=Path("/Applications");no_alias(parent);info=parent.stat();parent_identity=(info.st_dev,info.st_ino,info.st_uid,info.st_gid,stat.S_IMODE(info.st_mode))
    parent_acl=run(["/bin/ls","-lde",parent],env,30)[0].stdout.splitlines()[1:]
    recovery_cases=[];partial_slots={};last_recovery_helper=None;removal_inspections=[];last_removal_inspection=None
    operations=[];selections=[];known_slots={};profile=None;profile_hash=None;stage="open-capabilities";complete=False;cleaned=False;failure=None;failure_line=None;ls=None;deactivation=None;current_generation=0;last_installer=None
    def preserved():
        require(digest(marker.read_bytes())==marker_hash and (profile is None or digest(profile.read_bytes())==profile_hash),"Desktop operation changed unrelated data/profile")
        now=parent.stat();require((now.st_dev,now.st_ino,now.st_uid,now.st_gid,stat.S_IMODE(now.st_mode))==parent_identity and run(["/bin/ls","-lde",parent],env,30)[0].stdout.splitlines()[1:]==parent_acl,"Desktop operation changed the Applications container")
    def snapshot():
        result={}
        def regular(path,limit):
            raw=root_regular(path,limit);st=path.stat()
            return {"sha256":digest(raw),"bytes":st.st_size,"device":st.st_dev,"inode":st.st_ino,"mode":stat.S_IMODE(st.st_mode),"uid":st.st_uid,"gid":st.st_gid}
        def alias(path):
            no_alias(path.parent);st=path.lstat();require(stat.S_ISLNK(st.st_mode) and st.st_uid==0 and st.st_nlink==1,"Unexpected alias fixture")
            return {"aliasSHA256":digest(os.readlink(path).encode()),"inode":st.st_ino,"mode":st.st_mode,"uid":st.st_uid,"gid":st.st_gid}
        for path in receipt_paths:
            if path.exists() or path.is_symlink():result[path.name]=alias(path) if path.is_symlink() else regular(path,4<<20)
        if AUTHORITY.exists():result["activeRecord"]=regular(AUTHORITY/"state/deployment.json",16384)
        if DESKTOP.exists():
            no_alias(DESKTOP);names=sorted(p.name for p in DESKTOP.iterdir());require(len(names)<=64,"Desktop registry exceeds budget")
            for name in names:result["registration/"+name]=alias(DESKTOP/name) if (DESKTOP/name).is_symlink() else regular(DESKTOP/name,64<<10)
        if APP.is_symlink():result["publicAlias"]=alias(APP)
        elif APP.exists():
            no_alias(APP)
            for name in ("Contents/Info.plist","Contents/MacOS/"+BINARY,"Contents/Resources/BUILD-INFO.json"):
                result["public/"+name]=regular(APP/name,16<<20)
        return result
    def active(version,generation):
        value=json.loads(root_regular(AUTHORITY/"state/deployment.json",16384));candidate=core[version];slot=value["active"]
        require(value["generation"]==generation and value["pending"]==[] and value["highWaterVersion"]==version and slot["identity"]=={"version":version,"manifestSHA256":candidate["report"]["manifestSHA256"],"payloadSHA256":candidate["report"]["payloadSHA256"]} and re.fullmatch("[a-f0-9]{32}",slot["id"]) is not None,"Core state differs")
        app=AUTHORITY/"versions"/slot["id"]/BUNDLE_NAME;verify_deployment_bundle(app,candidate["manifest"],candidate["identity"],candidate["manifestBytes"])
        known_slots[slot["id"]]=(version,app)
        for old_version,old_app in known_slots.values():verify_deployment_bundle(old_app,core[old_version]["manifest"],core[old_version]["identity"],core[old_version]["manifestBytes"])
        return app/"Contents/MacOS/accessweaver"
    def install(name,version,role,success=True,generation=None):
        nonlocal stage,current_generation,last_installer
        stage=name;before=snapshot();candidate=core[version] if role=="core" else products[version] if role=="product" else desktop[version]["components"][role]
        package=candidate["package"];expected=candidate["report"]["packageSHA256"] if role=="core" else candidate["sha256"]
        require(digest(package.read_bytes())==expected,"Package changed before desktop acceptance")
        with product_install_log_window(product_mode) as log_observation:
            result,elapsed=run(["/usr/bin/sudo","-n","/usr/sbin/installer",*(["-dumplog"] if product_mode else []),"-pkg",package,"-target","/"],env,180,codes=tuple(range(256)))
            last_installer={"name":name,"version":version,"component":role,"exitCode":result.returncode,"packageSHA256":expected}
            if product_mode:
                last_installer["diagnostics"]=product_installer_observation(result.stdout,result.stderr)
                last_installer["packageKitLog"]=log_observation()
        if (result.returncode==0)!=success:
            if product_mode:print(json.dumps({"lastInstaller":last_installer}),flush=True)
            else:print((result.stdout+result.stderr)[-12000:].decode("utf-8",errors="replace").replace(str(capsule),"[owned-capsule]"),flush=True)
        require((result.returncode==0)==success and digest(package.read_bytes())==expected,"Unexpected desktop component Installer result: "+name)
        if not success:require(snapshot()==before,"Refused desktop operation changed app/record/receipt bytes")
        if success and role in ("core","product"):active(version,generation);current_generation=generation
        if success and role in ("metadata","product"):require(root_regular(DESKTOP/record_name(desktop[version]["record"]),64<<10)==desktop[version]["record"],"Installed registration bytes differ")
        if success and role in ("application","product"):verify_bundle(APP,desktop[version]["record"],core[version]["identity"])
        if success:
            for receipt_role in (("core","metadata","application") if role=="product" else (role,)):
                identifier=PACKAGE_ID if receipt_role=="core" else package_id(receipt_role,desktop[version]["record"])
                for suffix in (".plist",".bom"):root_regular(RECEIPTS/(identifier+suffix),4<<20)
                queried,_=run(["/usr/sbin/pkgutil","--pkg-info",identifier],env,30)
                info=dict(line.split(": ",1) if ": " in line else (line.rstrip(":"),"") for line in queried.stdout.decode().splitlines() if line)
                location=core[version]["report"]["archiveInspection"]["installLocation"] if receipt_role=="core" else ROOT if receipt_role=="metadata" else "/Applications"
                require(info.get("package-id")==identifier and info.get("version")==version and info.get("volume")=="/" and info.get("location") in (location,location.lstrip("/")),"Native public/core receipt identity differs")
        preserved();operations.append({"nativeReceiptVerified":success,"name":name,"version":version,"component":role,"exitCode":result.returncode,"elapsedMilliseconds":elapsed,"packageSHA256":expected,"refusedStatePreserved":not success,"passed":True})
    def selection(name,version,success=True):
        before=snapshot();result,elapsed=run([APP/"Contents/MacOS"/BINARY,"version","--json"],env,30,codes=tuple(range(256)))
        require((result.returncode==0)==success and snapshot()==before,"Public app selection mutated installation or returned unexpected exit")
        expected=core[version]["identity"] if success else None
        if success:require(json.loads(result.stdout)==expected,"Public entry executed unexpected active core")
        else:require(b"not active" in result.stderr,"Inactive public entry did not refuse")
        preserved();selections.append({"name":name,"expectedCoreBuild":expected,"exitCode":result.returncode,"elapsedMilliseconds":elapsed,"installationAndUserDataPreserved":True,"passed":True})
    def partial_observation(slot):
        child_env=dict(env,GITHUB_ACTIONS="true",RUNNER_ENVIRONMENT="github-hosted",RUNNER_OS="macOS",GITHUB_REPOSITORY="Yunushan/accessweaver",GITHUB_SHA=source,GITHUB_WORKSPACE=str(REPO),RUNNER_TEMP=str(temporary),ACCESSWEAVER_DISPOSABLE_MACOS_PRODUCT_RECOVERY_TEST="1",ACCESSWEAVER_MACOS_INSTALLER_ARCH=arch)
        code="import sys,json;sys.path.insert(0,sys.argv[1]);from macos_product_recovery import inspect_root_slot;print(json.dumps(inspect_root_slot(json.loads(sys.argv[2]))))"
        command=["/usr/bin/sudo","-n","/usr/bin/env","-i"]+[k+"="+v for k,v in sorted(child_env.items())]+[str(Path(sys.executable).resolve()),"-I","-B","-c",code,str(REPO/"scripts"),json.dumps(slot,separators=(",",":"))]
        result,_=run(command,env,60);value=json.loads(result.stdout)
        require(value["allKnownSourcePrefixesVerified"] is True,"Partial copy lacks exact source-prefix verification")
        return value
    def recovery_preserved(old_state):
        verify_bundle(APP,desktop[VERSIONS[1]]["record"],core[VERSIONS[1]]["identity"])
        version,old_app=known_slots[old_state["active"]["id"]]
        verify_deployment_bundle(old_app,core[version]["manifest"],core[version]["identity"],core[version]["manifestBytes"])
        for candidate in desktop.values():require(root_regular(DESKTOP/record_name(candidate["record"]),64<<10)==candidate["record"],"Recovery changed a protected registration")
        preserved()
    def recovery_helper(helper,action,name,limit=None):
        nonlocal last_recovery_helper
        candidate=core[VERSIONS[1]]
        require(digest(helper.read_bytes())==candidate["report"]["helperSHA256"],"Recovery helper changed")
        if limit is None:
            result,elapsed=run(["/usr/bin/sudo","-n",helper,action],env,60,codes=(0,1))
            value=json.loads(result.stdout)
            require(value["version"]==VERSIONS[1] and value["manifestSHA256"]==candidate["report"]["manifestSHA256"] and value["payloadSHA256"]==candidate["report"]["payloadSHA256"],"Recovery helper compiled subject differs")
            item={"name":name,"exitCode":result.returncode,"elapsedMilliseconds":elapsed,"result":value}
        else:
            child_env=dict(env,GITHUB_ACTIONS="true",RUNNER_ENVIRONMENT="github-hosted",RUNNER_OS="macOS",GITHUB_REPOSITORY="Yunushan/accessweaver",GITHUB_SHA=source,GITHUB_WORKSPACE=str(REPO),RUNNER_TEMP=str(temporary),ACCESSWEAVER_DISPOSABLE_MACOS_PRODUCT_RECOVERY_TEST="1",ACCESSWEAVER_MACOS_INSTALLER_ARCH=arch)
            code="import sys;sys.path.insert(0,sys.argv[1]);from macos_product_recovery import limited_exec;limited_exec(sys.argv[2],int(sys.argv[3]))"
            command=["/usr/bin/sudo","-n","/usr/bin/env","-i"]+[k+"="+v for k,v in sorted(child_env.items())]+[str(Path(sys.executable).resolve()),"-I","-B","-c",code,str(REPO/"scripts"),str(helper),str(limit)]
            result,elapsed=support.run(command,env,60,codes=tuple(range(-64,256)))
            last_recovery_helper={"name":name,"exitCode":result.returncode,"elapsedMilliseconds":elapsed,"stdoutSHA256":digest(result.stdout),"stderrSHA256":digest(result.stderr),"limitBytes":limit}
            lines=result.stdout.splitlines()
            if not lines or result.returncode not in (1,-signal.SIGXFSZ,128+signal.SIGXFSZ):print(result.stderr[-4000:].decode("utf-8",errors="replace").replace(str(capsule),"[owned-capsule]"),flush=True)
            require(lines,"Write-fault executor produced no kernel-limit evidence")
            applied=json.loads(lines[0])
            require(applied=={"schemaVersion":1,"euid":0,"softFileSizeBytes":limit,"hardFileSizeBytes":limit,"coreDumpLimitBytes":0,"scope":"owned-helper-process"},"Write-fault limit/owner differs")
            require(result.returncode in (1,-signal.SIGXFSZ,128+signal.SIGXFSZ),"Unexpected write-fault helper exit")
            item={"name":name,"exitCode":result.returncode,"elapsedMilliseconds":elapsed,"appliedLimit":applied,"stdoutSHA256":digest(result.stdout),"stderrSHA256":digest(result.stderr),"fileSizeSignalObserved":result.returncode in (-signal.SIGXFSZ,128+signal.SIGXFSZ)}
        last_recovery_helper=item
        return item
    def removal_inspection(name,version,success,generation):
        nonlocal stage,last_removal_inspection
        previous_stage=stage;stage="removal-inspection-"+name
        candidate=core[version];product=products[version];helper=capsule/("product-inspector-"+version)
        if not helper.exists():helper.write_bytes(product["helperBytes"]);helper.chmod(0o755)
        require(not helper.is_symlink() and helper.stat().st_nlink==1 and digest(helper.read_bytes())==product["helperSHA256"],"Removal inspector differs from actual product component")
        before=snapshot()
        result,elapsed=run(["/usr/bin/sudo","-n",helper,"inspect-product-removal"],env,60,codes=(0,1))
        last_removal_inspection={"name":name,"helperSHA256":product["helperSHA256"],"exitCode":result.returncode,"elapsedMilliseconds":elapsed,"stdoutSHA256":digest(result.stdout),"stderrSHA256":digest(result.stderr)}
        if result.returncode!=(0 if success else 1):print(result.stderr[-4000:].decode("utf-8",errors="replace").replace(str(capsule),"[owned-capsule]"),flush=True)
        value=json.loads(result.stdout)
        require(result.returncode==(0 if success else 1) and value["schemaVersion"]==2 and value["operation"]=="inspect-product-removal" and value["state"]==("inspected" if success else "refused") and value["version"]==version and value["manifestSHA256"]==candidate["report"]["manifestSHA256"] and value["payloadSHA256"]==candidate["report"]["payloadSHA256"] and value["desktopRecordSHA256"]==digest(desktop[version]["record"]) and value["generation"]==generation,"Removal inspection identity/result differs")
        require(value["inventoryScope"]=="core-history-public-app-registrations-incoming-receipts" and all(value[k] is False for k in ("mutationPerformed","productUninstallQualified","productionQualificationComplete")) and all(value[k] is success for k in ("incomingPayloadsInspected","installerReceiptsInspected","installerReceiptPathsVerified")),"Removal inspection exceeded qualified scope")
        if success:
            require(value["incomingPayloadCount"]==(1 if version==VERSIONS[0] else 2) and value["installerReceiptCount"]==(3 if version==VERSIONS[0] else 4) and value["receiptFileCount"]==2*value["installerReceiptCount"] and value["retainedCoreCopies"]==generation and value["desktopRegistrations"]==(1 if version==VERSIONS[0] else 2) and 1<=value["retainedStateRecords"]<=129 and re.fullmatch("[a-f0-9]{64}",value["inventorySHA256"]) is not None,"Removal inventory coverage differs")
        else:require(value["incomingPayloadCount"]==value["installerReceiptCount"]==value["receiptFileCount"]==value["retainedCoreCopies"]==value["retainedStateRecords"]==value["desktopRegistrations"]==0 and value["inventorySHA256"]=="","Refused removal inspection exposed a completed inventory")
        require(snapshot()==before,"Removal inspection changed app/record/receipt state")
        for old_version,old_app in known_slots.values():verify_deployment_bundle(old_app,core[old_version]["manifest"],core[old_version]["identity"],core[old_version]["manifestBytes"])
        for slot,inventory in partial_slots.values():require(partial_observation(slot)==inventory,"Removal inspection changed preserved partial evidence")
        preserved()
        removal_inspections.append({"name":name,"helperSHA256":product["helperSHA256"],"exitCode":result.returncode,"elapsedMilliseconds":elapsed,"result":value,"installationAndPrivateDataPreserved":True,"passed":True})
        stage=previous_stage
    libproc=ctypes.CDLL("/usr/lib/libproc.dylib");pidpath=libproc.proc_pidpath;pidpath.argtypes=[ctypes.c_int,ctypes.c_void_p,ctypes.c_uint32];pidpath.restype=ctypes.c_int
    def kernel_image(pid):
        buf=ctypes.create_string_buffer(4096);length=pidpath(pid,buf,len(buf))
        if length<=0:return None
        image=buf.value.decode("utf-8")
        return image.removeprefix("/System/Volumes/Data") if image.startswith("/System/Volumes/Data/Library/Application Support/") else image
    def owner(pid):
        result,_=run(["/bin/ps","-p",str(pid),"-o","uid="],env,5,codes=(0,1));raw=result.stdout.strip();return int(raw) if raw.isdigit() else None
    def controller_pid(path):
        result,_=run(["/bin/ps","-axo","pid=,uid="],env,5);require(len(result.stdout)<=1<<20,"Process inventory exceeds bound")
        found=[]
        for line in result.stdout.splitlines():
            fields=line.split()
            if len(fields)==2 and all(f.isdigit() for f in fields) and int(fields[1])==os.getuid():
                pid=int(fields[0])
                if kernel_image(pid)==str(path):found.append(pid)
        require(len(found)==1,"LaunchServices did not produce exactly one owned controller image");return found[0]
    try:
        help_result,_=run(["/usr/bin/open","-h"],env,30,codes=(0,1));help_bytes=help_result.stdout+help_result.stderr
        require(all(option in help_bytes for option in (b"--env",b"--stdout",b"--stderr")),"Native LaunchServices client lacks required private-environment/output capabilities")
        if product_mode:
            install("app-without-metadata-refused",VERSIONS[0],"application",False)
            install("product-clean-install",VERSIONS[0],"product",generation=1)
        else:install("core-clean-install",VERSIONS[0],"core",generation=1)
        exe=active(VERSIONS[0],1);template,_=run([exe,"show","discord-proxy"],env,30);saved=json.loads(template.stdout);saved["id"]="desktop-preserve";saved["name"]="Preserved desktop fixture profile"
        request=capsule/"profile.json";request.write_text(json.dumps(saved),encoding="utf-8");run([exe,"import",request],env,30)
        profile=user/"Library/Application Support/AccessWeaver/profiles/desktop-preserve.json";no_alias(profile);profile_hash=digest(profile.read_bytes())
        if not product_mode:
            install("app-without-metadata-refused",VERSIONS[0],"application",False)
            install("metadata-clean-install",VERSIONS[0],"metadata");install("public-app-clean-install",VERSIONS[0],"application")
        selection("initial-active",VERSIONS[0])
        if product_mode:removal_inspection("initial-complete",VERSIONS[0],True,1)
        stage="launchservices-controller";log=capsule/"launchservices.log";core_path=active(VERSIONS[0],1);pid=None;serving=False
        command=["/usr/bin/open","-W","-n","--stdout",str(log),"--stderr",str(log)]
        for key in ("HOME","TMPDIR","ACCESSWEAVER_HOME","ACCESSWEAVER_NO_BROWSER","LANG","LC_ALL","TZ"):command.extend(["--env",key+"="+env[key]])
        command.append(str(APP));started=time.monotonic();client_log=capsule/"launchservices-client.log"
        with client_log.open("xb") as output:child=subprocess.Popen(command,cwd=REPO,env=env,stdout=output,stderr=subprocess.STDOUT)
        try:
            deadline=time.monotonic()+30
            while time.monotonic()<deadline:
                if log.exists():
                    require(log.stat().st_size<=65536,"LaunchServices output exceeds limit")
                    if b"AccessWeaver is running at" in log.read_bytes() and b"Open this private launch file in your browser:" in log.read_bytes():break
                require(client_log.stat().st_size<=65536,"LaunchServices client output exceeds limit")
                if child.poll() is not None:print(client_log.read_bytes()[-8000:].decode("utf-8",errors="replace").replace(str(capsule),"[owned-capsule]"),flush=True)
                require(child.poll() is None,"LaunchServices exited before serving readiness");time.sleep(0.05)
            require(log.exists() and b"AccessWeaver is running at" in log.read_bytes(),"Public app did not reach serving readiness through LaunchServices")
            pid=controller_pid(core_path);require(owner(pid)==os.getuid(),"LaunchServices controller owner differs");serving=True
            line=next(line for line in log.read_text(encoding="utf-8").splitlines() if "AccessWeaver is running at" in line);url=line.split("AccessWeaver is running at",1)[1].strip();parsed=urllib.parse.urlsplit(url)
            require(parsed.scheme=="http" and parsed.hostname in ("127.0.0.1","::1","localhost") and parsed.username is None and parsed.password is None,"Unexpected controller URL")
            opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(url,timeout=10) as response:
                body=response.read((1<<20)+1);require(response.status==200 and len(body)<=1<<20 and b"AccessWeaver" in body,"Actual LaunchServices controller did not serve dashboard")
            lock=profile.parent.parent/".controller.lock";no_alias(lock);lock_info=lock.stat()
            require(stat.S_ISREG(lock_info.st_mode) and lock_info.st_uid==os.getuid() and lock_info.st_nlink==1,"Private controller lock ownership differs")
            with lock.open("rb") as probe:
                try:fcntl.flock(probe.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
                except BlockingIOError:pass
                else:fcntl.flock(probe.fileno(),fcntl.LOCK_UN);raise ValueError("LaunchServices ignored the private profile directory")
            launch_line=next(line for line in log.read_text(encoding="utf-8").splitlines() if line.startswith("Open this private launch file in your browser:"))
            launch_uri=urllib.parse.urlsplit(launch_line.split(":",1)[1].strip());launch_path=Path(urllib.parse.unquote(launch_uri.path))
            require(launch_uri.scheme=="file" and not launch_uri.netloc and not launch_uri.query and not launch_uri.fragment and launch_path.is_relative_to(user),"LaunchServices browser credential escaped private user directory")
            no_alias(launch_path);launch_info=launch_path.stat();require(stat.S_ISREG(launch_info.st_mode) and launch_info.st_uid==os.getuid() and launch_info.st_nlink==1 and stat.S_IMODE(launch_info.st_mode)==0o600 and launch_info.st_size<=16384,"Private browser credential file protection differs")
            credentials=set(re.findall(r"accessweaver-session=([A-Za-z0-9_-]{43})",launch_path.read_text(encoding="utf-8")));require(len(credentials)==1,"Missing private browser session credential")
            request=urllib.request.Request(urllib.parse.urljoin(url,"/api/v1/profiles"),headers={"X-AccessWeaver-Token":next(iter(credentials))})
            with opener.open(request,timeout=10) as response:
                body=response.read((1<<20)+1);require(response.status==200 and len(body)<=1<<20,"Authenticated private profile response exceeds bound")
                profiles=json.loads(body);require(type(profiles) is list and any(p.get("id")=="desktop-preserve" for p in profiles),"LaunchServices controller did not load private saved profile")
            if product_mode:removal_inspection("serving-controller-refused",VERSIONS[0],False,0)
            install("launchservices-live-product-upgrade-refused" if product_mode else "launchservices-live-core-upgrade-refused",VERSIONS[1],"product" if product_mode else "core",False)
            require(child.poll() is None and kernel_image(pid)==str(core_path) and owner(pid)==os.getuid(),"Refused upgrade disturbed LaunchServices controller")
            ls={"defaultNoArgumentLaunch":True,"kernelImageAndOrdinaryOwnerVerified":True,"dashboardHTTPVerified":True,"privateProfileLockVerified":True,"authenticatedSavedProfileVerified":True,"installerRefusalWhileServingVerified":True,"controllerRemainedRunning":True,"passed":False}
        finally:
            if pid is None and log.exists() and b"AccessWeaver is running at" in log.read_bytes():pid=controller_pid(core_path)
            if pid is not None and kernel_image(pid)==str(core_path):
                require(owner(pid)==os.getuid(),"Refuse signaling an unowned controller");os.kill(pid,signal.SIGTERM)
            stopped=child.wait(timeout=30)
            if serving:require(stopped==0 and kernel_image(pid)!=str(core_path),"Owned LaunchServices controller did not terminate cleanly")
        require(ls is not None,"Missing actual LaunchServices evidence");ls.update({"cleanShutdownVerified":True,"elapsedMilliseconds":int((time.monotonic()-started)*1000),"passed":True})
        if product_mode:
            install("product-upgrade",VERSIONS[1],"product",generation=2);selection("product-upgraded",VERSIONS[1])
            install("product-equal-reinstall",VERSIONS[1],"product",generation=3);selection("product-reinstalled",VERSIONS[1])
            install("older-product-refused",VERSIONS[0],"product",False)
            removal_inspection("older-helper-refused",VERSIONS[0],False,3)
        else:
            install("core-upgrade-with-public-v1",VERSIONS[1],"core",generation=2);selection("core-upgraded-public-v1",VERSIONS[1])
            install("metadata-upgrade",VERSIONS[1],"metadata");install("public-app-upgrade",VERSIONS[1],"application");selection("public-upgraded",VERSIONS[1])
            install("metadata-equal-reinstall",VERSIONS[1],"metadata");install("public-app-equal-reinstall",VERSIONS[1],"application")
            install("older-metadata-refused",VERSIONS[0],"metadata",False);install("older-public-app-refused",VERSIONS[0],"application",False)
        for kind,path in (("public-info",APP/"Contents/Info.plist"),("registration",DESKTOP/record_name(desktop[VERSIONS[1]]["record"]))):
            stage="changed-"+kind;original=root_regular(path,64<<10);good=capsule/(kind+"-original");bad=capsule/(kind+"-changed");good.write_bytes(original);bad.write_bytes(original+b" ")
            run(["/usr/bin/sudo","-n","/bin/cp",bad,path],env)
            if product_mode:
                install("changed-"+kind+"-product-refused",VERSIONS[1],"product",False)
                removal_inspection("changed-"+kind+"-refused",VERSIONS[1],False,3)
            else:
                install("changed-"+kind+"-core-refused",VERSIONS[1],"core",False)
                install("changed-"+kind+"-desktop-refused",VERSIONS[1],"application" if kind=="public-info" else "metadata",False)
            require(path.read_bytes()==original+b" ","Refused update repaired changed input")
            run(["/usr/bin/sudo","-n","/bin/cp",good,path],env);require(path.read_bytes()==original,"Owned original restoration failed")
        stage="public-app-alias";saved_app=capsule/"retained-public-app"
        verify_bundle(APP,desktop[VERSIONS[1]]["record"],core[VERSIONS[1]]["identity"])
        require(not saved_app.exists(),"Owned alias destination already exists");run(["/usr/bin/sudo","-n","/bin/mv",APP,saved_app],env)
        run(["/usr/bin/sudo","-n","/bin/ln","-s",saved_app,APP],env)
        if product_mode:
            install("public-alias-product-refused",VERSIONS[1],"product",False)
            removal_inspection("public-alias-refused",VERSIONS[1],False,3)
        else:install("public-alias-core-refused",VERSIONS[1],"core",False);install("public-alias-app-refused",VERSIONS[1],"application",False)
        require(APP.is_symlink() and os.readlink(APP)==str(saved_app),"Refusal changed public alias")
        verify_bundle(saved_app,desktop[VERSIONS[1]]["record"],core[VERSIONS[1]]["identity"])
        run(["/usr/bin/sudo","-n","/bin/rm","--",APP],env);require(not APP.exists() and not APP.is_symlink(),"Owned alias remains")
        run(["/usr/bin/sudo","-n","/bin/mv","-n",saved_app,APP],env)
        stage="registration-alias";record_path=DESKTOP/record_name(desktop[VERSIONS[1]]["record"]);saved_record=capsule/"retained-registration.json"
        original=root_regular(record_path,64<<10);run(["/usr/bin/sudo","-n","/bin/mv",record_path,saved_record],env)
        run(["/usr/bin/sudo","-n","/bin/ln","-s",saved_record,record_path],env)
        if product_mode:
            install("registration-alias-product-refused",VERSIONS[1],"product",False)
            removal_inspection("registration-alias-refused",VERSIONS[1],False,3)
        else:install("registration-alias-core-refused",VERSIONS[1],"core",False);install("registration-alias-metadata-refused",VERSIONS[1],"metadata",False)
        require(record_path.is_symlink() and os.readlink(record_path)==str(saved_record) and root_regular(saved_record,64<<10)==original,"Registration alias/destination changed")
        run(["/usr/bin/sudo","-n","/bin/rm","--",record_path],env);require(not record_path.exists() and not record_path.is_symlink(),"Registration alias remains")
        run(["/usr/bin/sudo","-n","/bin/mv","-n",saved_record,record_path],env)
        if product_mode:install("restored-product-reinstall",VERSIONS[1],"product",generation=4)
        else:install("restored-public-reinstall",VERSIONS[1],"application")
        selection("restored-active",VERSIONS[1])
        if product_mode:
            removal_inspection("restored-complete",VERSIONS[1],True,4)
            stage="removal-ownership-refusals";incoming_path=INPUT/core[VERSIONS[1]]["report"]["manifestSHA256"]
            for kind,path in (("incoming-payload",incoming_path/"INSTALL-MANIFEST.json"),("receipt-metadata",RECEIPTS/(PACKAGE_ID+".plist"))):
                original=root_regular(path,4<<20);good=capsule/(kind+"-good");bad=capsule/(kind+"-bad");good.write_bytes(original)
                if kind=="receipt-metadata":
                    changed=receipt_version_fixture(original,PACKAGE_ID,VERSIONS[1])
                else:changed=original+b" "
                bad.write_bytes(changed);run(["/usr/bin/sudo","-n","/bin/cp",bad,path],env)
                removal_inspection("changed-"+kind+"-refused",VERSIONS[1],False,4)
                require(root_regular(path,4<<20)==changed,"Removal inspection repaired changed ownership data")
                run(["/usr/bin/sudo","-n","/bin/cp",good,path],env);require(root_regular(path,4<<20)==original,"Owned ownership data restoration failed")
            for kind,path,saved in (("incoming",incoming_path,capsule/"retained-incoming"),("receipt-file",RECEIPTS/(PACKAGE_ID+".bom"),capsule/"retained-core-receipt.bom")):
                no_alias(path);original_info=path.stat();require(not saved.exists() and not saved.is_symlink(),"Ownership alias destination collides")
                run(["/usr/bin/sudo","-n","/bin/mv",path,saved],env);run(["/usr/bin/sudo","-n","/bin/ln","-s",saved,path],env)
                removal_inspection(kind+"-alias-refused",VERSIONS[1],False,4)
                saved_info=saved.stat();require(path.is_symlink() and os.readlink(path)==str(saved) and (saved_info.st_dev,saved_info.st_ino)==(original_info.st_dev,original_info.st_ino),"Removal inspection changed ownership alias or destination")
                run(["/usr/bin/sudo","-n","/bin/rm","--",path],env);require(not path.exists() and not path.is_symlink(),"Owned ownership alias remains")
                run(["/usr/bin/sudo","-n","/bin/mv","-n",saved,path],env);no_alias(path);require(path.stat().st_ino==original_info.st_ino,"Owned ownership identity restoration failed")
            extra=RECEIPTS/("io.github.yunushan.accessweaver.unknown-removal-qualification.bom");require(not extra.exists() and not extra.is_symlink(),"Unknown receipt fixture collides")
            fixture=capsule/"unknown-receipt";fixture.write_bytes(b"owned removal receipt qualification")
            run(["/usr/bin/sudo","-n","/bin/cp",fixture,extra],env);extra_info=extra.stat()
            removal_inspection("unrecorded-receipt-refused",VERSIONS[1],False,4)
            require(root_regular(extra,1024)==fixture.read_bytes() and extra.stat().st_ino==extra_info.st_ino,"Removal inspection changed unrecorded receipt")
            run(["/usr/bin/sudo","-n","/bin/rm","--",extra],env);require(not extra.exists() and not extra.is_symlink(),"Owned unknown receipt remains")
            removal_inspection("ownership-restored-complete",VERSIONS[1],True,4)
            unknown=AUTHORITY/"versions"/("f"*32);require(not unknown.exists() and not unknown.is_symlink(),"Unknown-slot fixture collides")
            run(["/usr/bin/sudo","-n","/bin/mkdir","-m","755",unknown],env);unknown_info=unknown.stat()
            removal_inspection("unrecorded-copy-refused",VERSIONS[1],False,4)
            current=unknown.lstat();require(stat.S_ISDIR(current.st_mode) and current.st_uid==0 and current.st_ino==unknown_info.st_ino and current.st_dev==unknown_info.st_dev and list(unknown.iterdir())==[],"Unknown-slot fixture changed")
            run(["/usr/bin/sudo","-n","/bin/rmdir",unknown],env)
            stage="product-write-fault-recovery";candidate=core[VERSIONS[1]]
            scripts=cpio(inflate(flat_members(candidate["package"].read_bytes())["Scripts"],32<<20,31));helper=capsule/"core-helper";helper.write_bytes(scripts["postinstall"]["data"]);helper.chmod(0o755)
            expected_identity={"version":VERSIONS[1],"manifestSHA256":candidate["report"]["manifestSHA256"],"payloadSHA256":candidate["report"]["payloadSHA256"]}
            for name,limit in (("metadata",4096),("controller",1<<20)):
                stage=name+"-write-fault";before=snapshot();old_state=json.loads(root_regular(AUTHORITY/"state/deployment.json",16384));base_generation=current_generation
                case={"name":name,"limitBytes":limit,"oldActiveSlotID":old_state["active"]["id"],"baseGeneration":base_generation,"helperSHA256":candidate["report"]["helperSHA256"],"operations":[],"passed":False};recovery_cases.append(case)
                prepared=recovery_helper(helper,"prepare-deployment","prepare");case["operations"].append(prepared)
                state=json.loads(root_regular(AUTHORITY/"state/deployment.json",16384))
                require(prepared["exitCode"]==0 and prepared["result"]["state"]=="prepared" and prepared["result"]["generation"]==base_generation and prepared["result"]["operationRecordPublished"] is True and len(state["pending"])==1,"Write-fault preparation differs")
                pending=state["pending"][0];slot=pending["slot"];case["partialSlot"]=slot
                require(pending["baseGeneration"]==base_generation and slot["id"]==prepared["result"]["slotID"] and slot["identity"]==expected_identity and state["active"]==old_state["active"] and state["highWaterVersion"]==VERSIONS[1],"Write-fault preparation changed active core")
                prepared_snapshot=snapshot();fault=recovery_helper(helper,"activate-deployment","limited-activate",limit);case["operations"].append(fault)
                require(snapshot()==prepared_snapshot,"Write-fault helper changed published app/record/receipt state");recovery_preserved(old_state)
                inventory=partial_observation(slot);case["partialInventory"]=inventory
                partial=[r for r in inventory["entries"] if r["kind"]=="file" and not r["complete"]]
                require(len(partial)==1 and partial[0]["bytes"]==limit and (partial[0]["path"] in ("INSTALL-MANIFEST.json","payload-SBOM.cdx.json") if name=="metadata" else partial[0]["path"]=="AccessWeaver.app/Contents/MacOS/accessweaver"),"Kernel limit did not interrupt the expected real copy")
                fingerprint=digest(json.dumps(inventory,sort_keys=True,separators=(",",":")).encode());case["partialFingerprintSHA256"]=fingerprint
                removal_inspection(name+"-pending-copy-refused",VERSIONS[1],False,base_generation)
                require(partial_observation(slot)==inventory,"Removal inspection changed pending partial copy")
                refused=recovery_helper(helper,"activate-deployment","partial-retry-refused");case["operations"].append(refused)
                require(refused["exitCode"]==1 and refused["result"]["state"]=="refused" and refused["result"]["generation"]==base_generation and snapshot()==prepared_snapshot and partial_observation(slot)==inventory,"Partial-copy retry failed to preserve/refuse")
                case["refusedRetryPreservedFingerprintSHA256"]=fingerprint;recovery_preserved(old_state);selection(name+"-fault-old-active",VERSIONS[1])
                abandoned=recovery_helper(helper,"abandon-deployment","explicit-abandon");case["operations"].append(abandoned)
                after=json.loads(root_regular(AUTHORITY/"state/deployment.json",16384))
                require(abandoned["exitCode"]==0 and abandoned["result"]["state"]=="abandoned" and abandoned["result"]["generation"]==base_generation and abandoned["result"]["operationRecordPublished"] is True and after["pending"]==[] and after["active"]==old_state["active"] and after["highWaterVersion"]==VERSIONS[1],"Explicit abandonment changed active core/fence")
                require(partial_observation(slot)==inventory and {k:v for k,v in snapshot().items() if k!="activeRecord"}=={k:v for k,v in before.items() if k!="activeRecord"},"Abandonment changed retained bytes or public receipts")
                recovery_preserved(old_state);case["abandonmentPreservedFingerprintSHA256"]=fingerprint;partial_slots[slot["id"]]=(slot,inventory)
                removal_inspection(name+"-abandoned-copy-refused",VERSIONS[1],False,base_generation)
                install(name+"-fault-product-retry",VERSIONS[1],"product",generation=base_generation+1)
                recovered=json.loads(root_regular(AUTHORITY/"state/deployment.json",16384))
                require(recovered["active"]["id"] not in (slot["id"],old_state["active"]["id"]) and partial_observation(slot)==inventory,"Product retry reused/changed an abandoned partial copy")
                selection(name+"-recovery-active",VERSIONS[1]);preserved()
                removal_inspection(name+"-retained-copy-refused",VERSIONS[1],False,current_generation)
                require(partial_observation(slot)==inventory,"Removal inspection changed retained partial copy")
                case.update({"recoveredGeneration":current_generation,"recoveredSlotID":recovered["active"]["id"],"recoveryPreservedFingerprintSHA256":fingerprint,"oldActiveCorePreservedDuringFault":True,"publicAppRegistrationsAndReceiptsPreservedDuringFault":True,"privateProfileAndContainerPreserved":True,"wholeProductRetryVerified":True,"passed":True})
        stage="deactivation-and-owned-cleanup";candidate=core[VERSIONS[1]];scripts=cpio(inflate(flat_members(candidate["package"].read_bytes())["Scripts"],32<<20,31));helper=capsule/"core-helper";helper.write_bytes(scripts["postinstall"]["data"]);helper.chmod(0o755)
        require(digest(helper.read_bytes())==candidate["report"]["helperSHA256"],"Deactivation helper differs from actual package")
        result,elapsed=run(["/usr/bin/sudo","-n",helper,"deactivate-deployment"],env,60);value=json.loads(result.stdout)
        require(value["generation"]==current_generation+1 and value["state"]=="inactive" and value["operationRecordPublished"] is True,"Core deactivation did not retain fence")
        deactivation={"generation":current_generation+1,"state":"inactive","operationRecordPublished":True,"exitCode":result.returncode,"elapsedMilliseconds":elapsed}
        selection("inactive-refused",VERSIONS[1],False);stage="deactivation-and-owned-cleanup"
        if product_mode:removal_inspection("inactive-core-refused",VERSIONS[1],False,current_generation+1)
        value=json.loads(root_regular(AUTHORITY/"state/deployment.json",16384));require(value["active"]["id"]=="" and value["pending"]==[] and value["generation"]==current_generation+1 and value["highWaterVersion"]==VERSIONS[1] and len(known_slots)==current_generation,"Unexpected final owned core state")
        for old_version,old_app in known_slots.values():verify_deployment_bundle(old_app,core[old_version]["manifest"],core[old_version]["identity"],core[old_version]["manifestBytes"])
        require({p.name for p in (AUTHORITY/"versions").iterdir()}==set(known_slots)|set(partial_slots),"Unexpected retained version during fixture cleanup")
        for slot,inventory in partial_slots.values():require(partial_observation(slot)==inventory,"Retained partial copy changed before owned cleanup")
        verify_bundle(APP,desktop[VERSIONS[1]]["record"],core[VERSIONS[1]]["identity"])
        require({p.name for p in DESKTOP.iterdir()}=={record_name(d["record"]) for d in desktop.values()},"Unexpected registration retained during cleanup")
        for d in desktop.values():require(root_regular(DESKTOP/record_name(d["record"]),64<<10)==d["record"],"Retained registration changed")
        for path in (AUTHORITY,INPUT,DESKTOP,APP):
            no_alias(path);info=path.stat();require(stat.S_ISDIR(info.st_mode) and info.st_uid==0 and info.st_gid==0 and stat.S_IMODE(info.st_mode)==0o755 and path in (AUTHORITY,INPUT,DESKTOP,APP),"Unsafe owned desktop cleanup target")
            aliases,_=run(["/usr/bin/sudo","-n","/usr/bin/find",path,"-type","l","-print"],env);require(not aliases.stdout.strip(),"Unexpected owned cleanup alias")
        preserved()
        for identifier in sorted(receipt_ids):run(["/usr/bin/sudo","-n","/usr/sbin/pkgutil","--forget",identifier],env,30)
        run(["/usr/bin/sudo","-n","/bin/rm","-rf","--",APP,DESKTOP,AUTHORITY,INPUT],env)
        require(all(not p.exists() and not p.is_symlink() for p in (APP,DESKTOP,AUTHORITY,INPUT,*receipt_paths)),"Owned public desktop fixture state remains")
        preserved();require(capsule.resolve().parent==temporary.resolve() and capsule.name.startswith("accessweaver-desktop-package-"),"Unsafe owned capsule cleanup");no_alias(capsule);shutil.rmtree(capsule);cleaned=True;complete=True
    except Exception as error:
        failure=type(error).__name__;trace=error.__traceback__
        while trace:
            if trace.tb_frame.f_code.co_filename==__file__:failure_line=trace.tb_lineno
            trace=trace.tb_next
    report={"schemaVersion":1,"sourceCommit":source,"runID":os.environ["GITHUB_RUN_ID"],"target":"darwin/"+arch,"stage":stage,"passed":complete,"failureType":failure,"failureSourceLine":failure_line,"operations":operations,"selections":selections,"launchServices":ls,"deactivation":deactivation,"corePackageSHA256":{v:core[v]["report"]["packageSHA256"] for v in VERSIONS},"desktopRecordSHA256":{v:digest(desktop[v]["record"]) for v in VERSIONS},"desktopPackageSHA256":{v:{role:c["sha256"] for role,c in desktop[v]["components"].items()} for v in VERSIONS},"actualOrderedComponentsExecuted":complete,"publicAppAndProtectedRegistrationsVerified":complete,"coreUpgradeWithPublicEntryVerified":complete,"actualUserDataAndContainerProtectionPreserved":complete,"ownedFixturesRemoved":cleaned,"installedProductCodeExecutedAsRoot":False,"publisherSignatureVerified":False,"notarized":False,"finderInteractiveQualificationComplete":False,"singleProductDistributionQualified":False,"productUninstallQualified":False,"managedEndpointQualified":False,"productionQualificationComplete":False}
    report["runAttempt"]=run_attempt
    if product_mode:
        report.update({"lastRemovalInspection":last_removal_inspection,"removalInspections":removal_inspections,"lifecycleKind":"single-product","actualSingleProductLifecycleVerified":complete,"productPackageSHA256":{v:p["sha256"] for v,p in products.items()},"installerLogging":installer_logging})
        if not complete:
            report["lastInstaller"]=last_installer
            try:
                state=json.loads(root_regular(AUTHORITY/"state/deployment.json",16384));active_slot=state.get("active",{});pending=state.get("pending")
                report["failedProductState"]={"recordAvailable":True,"generation":state.get("generation") if type(state.get("generation")) is int else None,"activeSlotPresent":isinstance(active_slot,dict) and bool(active_slot.get("id")),"pendingCount":len(pending) if type(pending) is list and len(pending)<=8 else None,"highWaterVersion":state.get("highWaterVersion") if state.get("highWaterVersion") in VERSIONS else None}
            except Exception:report["failedProductState"]={"recordAvailable":False}

    if product_mode:
        recovery_report={"schemaVersion":1,"sourceCommit":source,"runID":os.environ["GITHUB_RUN_ID"],"target":"darwin/"+arch,"version":VERSIONS[1],"stage":stage,"passed":complete,"failureType":failure,"failureSourceLine":failure_line,"corePackageSHA256":core[VERSIONS[1]]["report"]["packageSHA256"],"productPackageSHA256":products[VERSIONS[1]]["sha256"],"helperSHA256":core[VERSIONS[1]]["report"]["helperSHA256"],"cases":recovery_cases,"lastHelper":last_recovery_helper,"actualPackageHelperWriteFaultsVerified":complete,"explicitAbandonmentAndWholeProductRetryVerified":complete,"retainedPartialCopiesPreservedUntilOwnedCleanup":complete,"ownedFixturesRemoved":cleaned,"installedProductCodeExecutedAsRoot":False,"hostFilesystemPressureApplied":False,"actualInstallerProcessTerminated":False,"actualPowerLossTested":False,"productUninstallQualified":False,"wholeProductInterruptionRecoveryQualified":False,"productionQualificationComplete":False}
        recovery_report["runAttempt"]=run_attempt
        (base/"product-recovery-artifact.json").write_text(json.dumps(recovery_report,indent=2)+"\n",encoding="utf-8")
    (base/("product-lifecycle-artifact.json" if product_mode else "desktop-lifecycle-artifact.json")).write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
    require(complete,"Native public desktop acceptance failed at "+stage+"; owned state retained")
    print(json.dumps({"target":report["target"],"actualInstallerOperations":len(operations),"launchServicesDefaultUI":True,"passed":True,"productionQualificationComplete":False}))

if __name__=="__main__":
    require(sys.argv[1:] in ([],["--product"]),"Expected no arguments or --product")
    main(product_mode=sys.argv[1:]==["--product"])
