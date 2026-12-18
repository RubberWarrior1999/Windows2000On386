"""Freeze after the owned guest launcher and children exit, or a hard budget."""
import inspect
import runtime_harness_v58 as prior
REFERENCE=prior.run
def run(vm,label,seconds,post_logon_seconds=180):
    assert inspect.getsource(prior.previous.run).count('post_logon_seconds=post_logon_seconds,cpu_label=')==1
    state={'seen':False,'completed':False}
    def stopper(result):
        names={p['name'].lower() for p in result.get('processes',[])};active=bool(names&{'b43probe.exe','b62kr.exe','b62sd.exe'})
        state['seen']|=active
        state['completed']=state['seen'] and not active
        return state['completed']
    source=inspect.getsource(REFERENCE)
    old='code=inspect.getsource(previous.run)';new="code=inspect.getsource(previous.run).replace('post_logon_seconds=post_logon_seconds,cpu_label=', 'post_logon_seconds=post_logon_seconds,stop_when=stopper,cpu_label=')";assert source.count(old)==1;source=source.replace(old,new)
    source=source.replace("namespace=dict(previous.__dict__);","namespace=dict(previous.__dict__);namespace['stopper']=stopper;")
    namespace=dict(prior.__dict__);namespace['stopper']=stopper;exec(compile(source,'v62-owned-launcher-completion','exec'),namespace);namespace['run'](vm,label,seconds,post_logon_seconds)
