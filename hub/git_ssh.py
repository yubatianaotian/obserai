"""Fixed-repository Git transport using the existing authorized Argo SSH identity."""
import base64,json,os,re,subprocess,tempfile
from pathlib import Path
URL='git@gitlab.example.com:sre/gitops-prod.git'
REPOSITORIES={'sre/gitops-prod':URL,'sre/gitops-staging':'git@gitlab.example.com:sre/gitops-staging.git'}
DIRECTORY=Path('/state/gitops-repository')

class GitSSH:
    def __init__(self,config):
        if config.get('project') not in REPOSITORIES or config.get('branch')!='main':raise ValueError('repository outside local grant')
        self.url=REPOSITORIES[config['project']]
        self.directory=DIRECTORY
        self.env={**os.environ,'GIT_TERMINAL_PROMPT':'0','GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null',
            'GIT_SSH_COMMAND':'ssh -i /gitops/ssh-key -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/gitops/known_hosts',
            'GIT_AUTHOR_NAME':'ObserAI','GIT_AUTHOR_EMAIL':'obserai@example.com','GIT_COMMITTER_NAME':'ObserAI','GIT_COMMITTER_EMAIL':'obserai@example.com'}
        if not self.directory.exists():self.run('init','--bare',str(self.directory))
    def run(self,*args,body=None,env=None,allow_fail=False):
        result=subprocess.run(['git','--git-dir='+str(self.directory),*args],input=body,text=True,capture_output=True,timeout=45,env=env or self.env)
        if result.returncode and not allow_fail:raise ValueError('Git operation failed; no automatic retry: '+result.stderr[-250:])
        return result
    @staticmethod
    def ref(ref):
        if not re.fullmatch('[0-9a-f]{40}',ref):raise ValueError('invalid Git revision')
        return ref
    def ensure(self,ref):
        self.ref(ref)
        if not self.directory.exists():self.run('init','--bare',str(self.directory))
        if self.run('cat-file','-e',ref+'^{commit}',allow_fail=True).returncode:self.run('fetch','--no-tags','--depth=1',self.url,ref)
    def head(self):
        result=self.run('ls-remote',self.url,'refs/heads/main').stdout.split()
        if len(result)!=2:raise ValueError('main branch missing')
        return self.ref(result[0])
    def file(self,path,ref):
        self.ensure(ref)
        return {'content':base64.b64encode(self.run('show',ref+':'+path).stdout.encode()).decode(),'last_commit_id':ref}
    def call(self,path,body):
        if path!='/repository/commits' or body.get('branch')!='main':raise ValueError('unsupported Git operation')
        actions=body['actions']
        if len(actions)!=2 or len({a['file_path'] for a in actions})!=2:raise ValueError('expected two fixed files')
        for a in actions:
            if not re.fullmatch(r'((applications|spf)/[a-z0-9-]+|infrastructure/tracing)/prod/(kustomization\.yaml|obserai-memory-[a-z0-9-]+\.json)',a['file_path']):raise ValueError('path outside memory grant')
            if a['action'] not in ('update','create'):raise ValueError('invalid file action')
        if len({str(Path(a['file_path']).parent) for a in actions})!=1:raise ValueError('cross-application change rejected')
        expected=self.ref(actions[0]['last_commit_id']);self.ensure(expected)
        if self.head()!=expected:raise ValueError('Git head changed; reevaluate')
        with tempfile.TemporaryDirectory(prefix='obserai-index-',dir=self.directory.parent) as tmp:
            env={**self.env,'GIT_INDEX_FILE':str(Path(tmp)/'index')}
            self.run('read-tree',expected,env=env)
            for a in actions:
                exists=self.run('cat-file','-e',expected+':'+a['file_path'],allow_fail=True).returncode==0
                if (a['action']=='create' and exists) or (a['action']=='update' and (not exists or a['last_commit_id']!=expected)):raise ValueError('file identity changed')
                blob=self.run('hash-object','-w','--stdin',body=a['content'],env=env).stdout.strip()
                self.run('update-index','--add','--cacheinfo','100644',blob,a['file_path'],env=env)
            tree=self.run('write-tree',env=env).stdout.strip()
            commit=self.run('commit-tree',tree,'-p',expected,body=body['commit_message']+'\n',env=env).stdout.strip()
            changed=set(self.run('diff-tree','--no-commit-id','--name-only','-r',expected,commit).stdout.splitlines())
            if changed!={a['file_path'] for a in actions}:raise ValueError('unexpected or empty Git change')
            # A normal fast-forward push rejects a concurrent writer; no force push.
            self.run('push',self.url,commit+':refs/heads/main')
            return {'id':commit,'parent_ids':[expected]}
