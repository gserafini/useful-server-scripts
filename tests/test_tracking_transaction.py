"""Tracker I/O only: real process/lock/filesystem fixtures, no firewall code."""
import hashlib, os, re, subprocess, tempfile, unittest
from pathlib import Path
from fixture_process_guard import capture_fixture,run_fixture,spawn_fixture
SCRIPT=Path(__file__).resolve().parents[1]/'scripts/csf_ban_wp_login_attackers'
class TransactionTests(unittest.TestCase):
 def setUp(self):
  self.root=Path(tempfile.mkdtemp(prefix='tracker-txn-',dir=(os.environ.get('TMPDIR') or os.path.expanduser('~/.cache'))));self.tracker=self.root/'tracker';self.tracker.write_text('203.0.113.9 # retain\n');self.tracker.chmod(0o600)
  source=SCRIPT.read_text();pieces=[]
  for name in ['tracking_lock','tracking_snapshot','tracking_merge','tracking_merge_rows','tracking_publish','tracking_discard','tracking_keep_changes_only','tracking_record_failure']:
   match=re.search(r'^'+name+r'\(\) \{.*?^\}',source,re.S|re.M)
   self.assertIsNotNone(match,'missing shared tracker I/O primitive '+name)
   pieces.append(match.group(0))
  self.lib=self.root/'functions.sh';self.lib.write_text('\n'.join(pieces)+'\n');self.env={'PATH':'/usr/bin:/bin','LANG':'C','TMPDIR':str(self.root),'IP_TRACKING_FILE':str(self.tracker)}
 def run_shell(self,body):return run_fixture(['bash','-c','source "$1"; '+body,'fixture',str(self.lib)],env=self.env,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15)
 def snapshot(self):
  r=self.run_shell('tracking_snapshot');self.assertEqual(r.returncode,0,r.stderr);return Path(r.stdout.strip())
 def publish(self,ctx,extra=''):return self.run_shell(extra+' tracking_publish "'+str(ctx)+'"')
 def test_snapshot_preserves_source_and_releases_mutex(self):
  original=self.tracker.read_bytes();ctx=self.snapshot();self.assertEqual((ctx/'source').read_bytes(),original);self.assertEqual(self.tracker.read_bytes(),original);self.assertEqual(ctx.stat().st_mode&0o777,0o700)
  r=run_fixture(['flock','-w','1',str(self.tracker)+'.lock','true'],timeout=3,stdout=subprocess.PIPE,stderr=subprocess.PIPE);self.assertEqual(r.returncode,0)
 def test_publish_preserves_owner_group_mode(self):
  self.tracker.chmod(0o640);before=self.tracker.stat();ctx=self.snapshot();(ctx/'next').write_text('203.0.113.9 # retain\n203.0.113.10 # added\n');r=self.publish(ctx);self.assertEqual(r.returncode,0,r.stderr);after=self.tracker.stat();self.assertEqual((before.st_uid,before.st_gid,before.st_mode&0o777),(after.st_uid,after.st_gid,after.st_mode&0o777));self.assertIn('203.0.113.10',self.tracker.read_text())
 # Another writer changed the records after our snapshot: only our own changed lines go into the current list.
 LIVE='ipset() { for x in $LIVE_IPS; do [ "$3" = "$x" ] && return 0; done; echo "$3 is NOT in set $2." >&2; return 1; };'
 def merge_case(self,base,ours,theirs,live=''):
  self.tracker.write_text(base);ctx=self.snapshot();(ctx/'next').write_text(ours);self.tracker.write_text(theirs)
  r=self.publish(ctx,"LIVE_IPS='"+live+"';"+self.LIVE);return ctx,r,self.tracker.read_text()
 def test_external_append_is_kept_and_our_line_is_added(self):
  ctx,r,now=self.merge_case('203.0.113.9 # retain\n','203.0.113.9 # retain\n203.0.113.1 # ours\n','203.0.113.9 # retain\n203.0.113.11 # concurrent\n')
  self.assertEqual(r.returncode,0,r.stderr);self.assertEqual(now,'203.0.113.9 # retain\n203.0.113.11 # concurrent\n203.0.113.1 # ours\n');self.assertEqual(self.tracker.stat().st_mode&0o777,0o600)
  self.assertEqual(self.run_shell('tracking_discard "'+str(ctx)+'"').returncode,0);self.assertFalse(ctx.exists())
 def test_replaced_file_with_the_same_rows_is_no_obstacle(self):
  ctx=self.snapshot();(ctx/'next').write_text('203.0.113.9 # retain\n203.0.113.1 # ours\n');new=self.root/'replacement';new.write_bytes(self.tracker.read_bytes());new.chmod(0o600);new.replace(self.tracker)
  r=self.publish(ctx);self.assertEqual(r.returncode,0,r.stderr);self.assertEqual(self.tracker.read_text(),'203.0.113.9 # retain\n203.0.113.1 # ours\n')
 def test_same_address_added_twice_keeps_one_row_and_the_permanent_mark(self):
  for ours,theirs,want in [('a','b','b'),('a do not delete','b','a do not delete'),('a','b do not delete','b do not delete')]:
   _,r,now=self.merge_case('','203.0.113.1 # '+ours+'\n','203.0.113.1 # '+theirs+'\n');self.assertEqual(r.returncode,0,r.stderr);self.assertEqual(now,'203.0.113.1 # '+want+'\n')
 def test_removal_survives_and_foreign_removal_is_not_undone(self):
  _,r,now=self.merge_case('203.0.113.1 # x\n203.0.113.2 # y\n203.0.113.3 # z\n','203.0.113.2 # y\n203.0.113.3 # z\n','203.0.113.1 # x\n203.0.113.3 # z\n203.0.113.4 # new\n')
  self.assertEqual(r.returncode,0,r.stderr);self.assertEqual(now,'203.0.113.3 # z\n203.0.113.4 # new\n')
 def test_removed_here_and_changed_there_follows_the_firewall(self):
  for ours,theirs in [('','203.0.113.1 # upgraded\n'),('203.0.113.1 # upgraded\n','')]:
   for live,want in [('203.0.113.1','203.0.113.1 # upgraded\n'),('','')]:
    _,r,now=self.merge_case('203.0.113.1 # x\n',ours,theirs,live);self.assertEqual(r.returncode,0,r.stderr);self.assertEqual(now,want)
 def test_unreadable_firewall_never_decides_a_conflict(self):
  self.tracker.write_text('203.0.113.1 # x\n');ctx=self.snapshot();(ctx/'next').write_text('');self.tracker.write_text('203.0.113.1 # upgraded\n')
  r=self.publish(ctx,'ipset() { echo "Kernel error" >&2; return 1; };');self.assertNotEqual(r.returncode,0);self.assertEqual(self.tracker.read_text(),'203.0.113.1 # upgraded\n')
 def test_comments_blank_lines_and_duplicates_survive(self):
  base='# head\n\n203.0.113.9 # a\n203.0.113.9 # b\n';_,r,now=self.merge_case(base,base+'203.0.113.1 # ours\n',base+'203.0.113.2 # theirs\n');self.assertEqual(r.returncode,0,r.stderr)
  self.assertEqual(now,base+'203.0.113.2 # theirs\n203.0.113.1 # ours\n')
 def drifting(self,times):
  ctx=self.snapshot();(ctx/'next').write_text('203.0.113.9 # retain\n203.0.113.1 # ours\n');self.tracker.write_text(self.tracker.read_text()+'203.0.113.50 # first\n')
  wrap='eval "real_$(declare -f tracking_merge)"; tracking_merge() { real_tracking_merge "$@" || return; n=$(cat "'+str(self.root)+'/n" 2>/dev/null || echo 0); if [ "$n" -lt '+str(times)+' ]; then echo $((n+1)) > "'+str(self.root)+'/n"; echo "203.0.113.$((60+n)) # during" >> "$IP_TRACKING_FILE"; fi; };'
  return ctx,self.publish(ctx,wrap)
 def test_list_that_changes_again_during_the_merge(self):
  ctx,r=self.drifting(3);self.assertEqual(r.returncode,0,r.stderr);self.assertEqual([x.split()[0] for x in self.tracker.read_text().splitlines()],['203.0.113.'+n for n in ['9','50','60','61','62','1']])
 def test_list_that_never_rests_stops_without_harm(self):
  ctx,r=self.drifting(99);self.assertNotEqual(r.returncode,0);self.assertNotIn('ours',self.tracker.read_text());self.assertIn('beforeimage',r.stderr)
 def test_writers_publish_in_turn_and_an_unsafe_queue_stops_before_any_change(self):
  ctx=self.snapshot();(ctx/'next').write_text('203.0.113.9 # retain\n203.0.113.1 # ours\n')
  r=self.publish(ctx,'flock() { [ "${@: -1}" = 5 ] && return 1; command flock "$@"; };');self.assertNotEqual(r.returncode,0);self.assertIn('fuser -v',r.stderr);self.assertEqual(self.tracker.read_text(),'203.0.113.9 # retain\n')
  queue=self.root/'tracker.queue.lock';queue.unlink();queue.symlink_to(self.tracker);r=self.publish(ctx);self.assertNotEqual(r.returncode,0);self.assertEqual(self.tracker.read_text(),'203.0.113.9 # retain\n')
  queue.unlink();r=self.publish(ctx);self.assertEqual(r.returncode,0,r.stderr);self.assertIn('ours',self.tracker.read_text())
 def test_strict_transaction_is_never_merged(self):
  ctx=self.snapshot();(ctx/'next').write_text('');(ctx/'strict').write_text('');self.tracker.write_text(self.tracker.read_text()+'203.0.113.11 # concurrent\n');now=self.tracker.read_text()
  r=self.publish(ctx);self.assertNotEqual(r.returncode,0);self.assertIn('beforeimage',r.stderr);self.assertEqual(self.tracker.read_text(),now)
 def test_failure_receipt_keeps_changed_lines_not_whole_copies(self):
  big=''.join('198.51.%d.%d # row\n'%(a,b) for a in range(20) for b in range(200));self.tracker.write_text(big);ctx=self.snapshot();(ctx/'next').write_text(big.replace('198.51.3.3 # row\n','')+'203.0.113.1 # ours\n');(ctx/'affected').write_text('203.0.113.1\n')
  r=self.run_shell('tracking_record_failure "'+str(ctx)+'" "'+str(ctx)+'/affected" blacklist live-add-succeeded');self.assertEqual(r.returncode,0,r.stderr)
  self.assertEqual((ctx/'changes').read_text(),'- 198.51.3.3 # row\n+ 203.0.113.1 # ours\n');self.assertIn('203.0.113.1',(ctx/'failure.tsv').read_text())
  for name in ['source','next','published']:self.assertFalse((ctx/name).exists(),name)
  self.assertLess(sum(f.stat().st_size for f in ctx.iterdir()),2000);self.assertEqual(self.tracker.read_text(),big)
 def test_symlink_and_multilink_targets_refused(self):
  real=self.root/'real';self.tracker.rename(real);self.tracker.symlink_to(real);r=self.run_shell('tracking_snapshot');self.assertNotEqual(r.returncode,0);self.tracker.unlink();os.link(real,self.tracker);r=self.run_shell('tracking_snapshot');self.assertNotEqual(r.returncode,0)
 def test_foreign_owner_refused(self):
  os.chown(self.tracker,65534,65534);r=self.run_shell('tracking_snapshot');self.assertNotEqual(r.returncode,0);self.assertIn('owner',r.stderr)
 def test_failed_atomic_publish_leaves_original_and_evidence(self):
  before=self.tracker.read_bytes();ctx=self.snapshot();(ctx/'next').write_text('new\n');r=self.publish(ctx,'mv() { return 9; };');self.assertNotEqual(r.returncode,0);self.assertEqual(self.tracker.read_bytes(),before);self.assertTrue((ctx/'next').exists())
 def test_symlink_candidate_refused(self):
  ctx=self.snapshot();(ctx/'next').symlink_to(self.tracker);r=self.publish(ctx);self.assertNotEqual(r.returncode,0);self.assertIn('retain',self.tracker.read_text())
 def test_modified_snapshot_refused(self):
  ctx=self.snapshot();(ctx/'source').write_text('changed source\n');(ctx/'next').write_text('new\n');r=self.publish(ctx);self.assertNotEqual(r.returncode,0);self.assertIn('retain',self.tracker.read_text())
 def test_hash_guard_independent_of_stat(self):
  ctx=self.snapshot();(ctx/'next').write_text('new\n');old=self.tracker.read_text();self.tracker.write_text(old.replace('retain','RETAIN'));r=self.publish(ctx,'stat() { if [ "${@: -1}" = "$IP_TRACKING_FILE" ]; then cat "'+str(ctx)+'/metadata"; else command stat "$@"; fi; };');self.assertNotEqual(r.returncode,0);self.assertIn('RETAIN',self.tracker.read_text())
 def test_snapshot_mode_tamper_refused(self):
  ctx=self.snapshot();(ctx/'source').chmod(0o666);(ctx/'next').write_text('new\n');r=self.publish(ctx);self.assertNotEqual(r.returncode,0);self.assertEqual(self.tracker.stat().st_mode&0o777,0o600)
 def cleanup_worker(self,proc):
  if not getattr(proc,'_fixture_finished',False):self.capture_worker(proc,0,force_stop='private worker teardown')
 def capture_worker(self,proc,timeout,force_stop=None):
  result=capture_fixture(proc,timeout,force_stop=force_stop);proc._fixture_finished=True
  import json
  (self.root/('worker-'+str(proc.pid)+'.json')).write_text(json.dumps(result,indent=2))
  if result['error'] and force_stop is None:self.fail('private worker capture failed: '+repr(result))
  self.assertTrue(result['cleanup']['directChildReaped'],'private direct child not reaped; retained receipt')
  self.assertFalse(result['cleanup']['pipeWritersUnknown'],'unknown pipe writers; inspect retained receipt')
  self.assertEqual(result['cleanup']['errors'],[],'guarded worker cleanup errors; inspect receipt')
  return result['stdout'],result['stderr']
 def test_two_processes_with_the_same_snapshot_keep_both_rows(self):
  worker='source "$1"; ctx=$(tracking_snapshot) || exit; printf "%s\\n" "$ctx" > "$2"; while [ ! -e "$3" ]; do sleep 0.02; done; cp "$ctx/source" "$ctx/next"; printf "%s\\n" "$4" >> "$ctx/next"; tracking_publish "$ctx"'
  processes=[]
  for n in [1,2]:
   processes.append(spawn_fixture(['bash','-c',worker,'fixture',str(self.lib),str(self.root/('ready'+str(n))),str(self.root/('go'+str(n))),'203.0.113.'+str(n)+' # writer'+str(n)],env=self.env,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE))
   self.addCleanup(self.cleanup_worker,processes[-1])
  import time
  deadline=time.monotonic()+5
  while not all((self.root/('ready'+str(n))).exists() for n in [1,2]):
   if time.monotonic()>deadline:
    for proc in processes:self.capture_worker(proc,0,force_stop='private snapshot barrier deadline')
    self.fail('workers did not reach private snapshot barrier')
   time.sleep(0.02)
  (self.root/'go1').touch();out1=self.capture_worker(processes[0],5);self.assertEqual(processes[0].returncode,0,out1[1]);(self.root/'go2').touch();out2=self.capture_worker(processes[1],5);self.assertEqual(processes[1].returncode,0,out2[1]);self.assertIn('writer1',self.tracker.read_text());self.assertIn('writer2',self.tracker.read_text())
 def test_published_image_and_hash_retained_until_explicit_discard(self):
  ctx=self.snapshot();after=b'203.0.113.9 # retain\n203.0.113.1 # new\n';(ctx/'next').write_bytes(after);r=self.publish(ctx);self.assertEqual(r.returncode,0,r.stderr);self.assertEqual((ctx/'published').read_bytes(),after);self.assertEqual((ctx/'after.sha').read_text().strip(),hashlib.sha256(after).hexdigest());self.assertRegex((ctx/'commit').read_text(),r'^published [0-9]{4}-')
 def test_cross_device_candidate_refused_before_rename(self):
  ctx=self.snapshot();(ctx/'next').write_text('new\n');before=self.tracker.read_bytes()
  stub='stat() { if [[ "$1" = -c && "$2" = "%d|%i|%h|%u|%g|%a|%s" && "${@: -1}" = "'+str(ctx)+'/next" ]]; then command stat "$@" | sed "s/^[^|]*/999999/"; else command stat "$@"; fi; };'
  r=self.publish(ctx,stub);self.assertNotEqual(r.returncode,0);self.assertIn('filesystem',r.stderr);self.assertEqual(self.tracker.read_bytes(),before)
 def test_failed_lock_and_exception_release_file_descriptor(self):
  r=self.run_shell('flock() { return 1; }; tracking_snapshot');self.assertNotEqual(r.returncode,0)
  r=self.run_shell('tracking_lock || exit; exit 42');self.assertEqual(r.returncode,42);ctx=self.snapshot();self.assertTrue(ctx.exists())
 def test_context_discard_only_removes_own_known_files(self):
  ctx=self.snapshot();(ctx/'next').write_text('new\n');r=self.run_shell('tracking_discard "'+str(ctx)+'"');self.assertEqual(r.returncode,0,r.stderr);self.assertFalse(ctx.exists());self.assertTrue(self.tracker.exists())
if __name__=='__main__':unittest.main(verbosity=2)
