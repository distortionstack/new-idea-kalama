import hashlib,io,json,tarfile,zipfile
from pathlib import PurePosixPath,Path
archive=Path('/tmp/round01-tomcat-image.tar')
target='usr/local/tomcat/lib/ecj-4.20.jar'
state=None
with tarfile.open(archive) as outer:
 manifest=json.load(outer.extractfile('manifest.json'))
 assert len(manifest)==1 and manifest[0]['RepoTags']==['tomcat:9.0.98-jdk17-temurin']
 for layer in manifest[0]['Layers']:
  deletes=[]; replacement=None
  with tarfile.open(fileobj=outer.extractfile(layer),mode='r|*') as tar:
   for member in tar:
    name=member.name.removeprefix('./').lstrip('/')
    path=PurePosixPath(name); base=path.name; parent=str(path.parent)
    if base=='.wh..wh..opq': deletes.append(parent+'/')
    elif base.startswith('.wh.'): deletes.append(str(path.with_name(base[4:])))
    elif name==target:
     replacement=(tar.extractfile(member).read(),layer) if member.isfile() else ('NOT_REGULAR',layer)
    elif target.startswith(name.rstrip('/')+'/') and not member.isdir(): deletes.append(name.rstrip('/')+'/')
  if state and any(target==d or target.startswith(d.rstrip('/')+'/') for d in deletes): state=None
  if replacement is not None: state=replacement
assert state and isinstance(state[0],bytes)
data,layer=state
with zipfile.ZipFile(io.BytesIO(data)) as z:
 manifest_text=z.read('META-INF/MANIFEST.MF').decode('utf-8')
 fields={}
 for line in manifest_text.splitlines():
  if ': ' in line and not line.startswith(' '):
   k,v=line.split(': ',1)
   if k in ('Bundle-Name','Bundle-SymbolicName','Bundle-Version','Implementation-Title','Implementation-Version','Specification-Title','Specification-Version'): fields[k]=v
out={'scope':'Local image filesystem layer metadata only; no container started, no vulnerability or runtime inference. Whiteouts and later overrides applied.', 'image_tag':'tomcat:9.0.98-jdk17-temurin','local_image_id':'sha256:baafc39d5598aac501d7b5e0d25ea0db46c1736fe598b2232e76c3de4ddbacac','archive_path':'/tmp/round01-tomcat-image.tar','archive_sha256':hashlib.file_digest(archive.open('rb'),'sha256').hexdigest(),'component_path':'/'+target,'source_layer':layer,'artifact_sha256':hashlib.sha256(data).hexdigest(),'size_bytes':len(data),'jar_manifest_fields':fields,'missing':['package ownership and provenance beyond local image','source revision binding','runtime use','case-bound EvidenceBundle'], 'method':'docker image save of listed local image, then inspect tar layers in manifest order; apply whiteouts and replacements, hash final JAR and read META-INF/MANIFEST.MF; no filesystem extraction or execution.'}
p=Path('research/ROUND-01/evidence/ENV-18/real_image_inventory.json'); assert json.loads(p.read_text()) == out; print('ENV-18 image and JAR inventory verified')

