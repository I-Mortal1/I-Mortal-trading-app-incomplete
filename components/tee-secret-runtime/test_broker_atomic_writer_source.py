"""I_Mortal atomic writer source contracts; not native/action acceptance."""
from pathlib import Path
import unittest
BASE=Path(__file__).parent
class Tests(unittest.TestCase):
 def setUp(self):self.text=(BASE/'broker_atomic_writer.c').read_text()
 def test_process_latch_precedes_inputs(self):
  self.assertLess(self.text.index('atomic_exchange_explicit(&attempted,1,memory_order_relaxed)'),self.text.index('if(!input'))
  self.assertIn('static atomic_uint attempted',self.text)
  self.assertIn('ATOMIC_INT_LOCK_FREE==2',self.text)
  self.assertNotIn('static unsigned attempted',self.text)
  self.assertNotIn('attempted=0',self.text)
 def test_public_snapshot_before_reservation(self):
  self.assertLess(self.text.index('memcpy(bytes,frame,size)'),self.text.index('reserve(claim,pipe,&deadline,context)'))
  self.assertIn('claim=*input',self.text);self.assertIn('pipe=*input_pipe',self.text)
 def test_both_sides_recheck(self):
  for term in ('imortal_broker_claimed_request_frame_check(bytes,size,&claim)',
               'imortal_broker_writer_pipe_check(&pipe,size)'):
   self.assertEqual(self.text.count(term),2)
   self.assertLess(self.text.index(term),self.text.index('reserve(claim,pipe,&deadline,context)'))
   self.assertGreater(self.text.rindex(term),self.text.index('reserve(claim,pipe,&deadline,context)'))
 def test_one_write_no_retry_or_dynamic_access(self):
  self.assertEqual(self.text.count('write(pipe.descriptor,bytes,size)'),1)
  self.assertIn('count>=0&&(size_t)count==size',self.text)
  for term in ('while(', 'for(', 'getenv(', 'open(', 'connect(', 'execve', 'read('):self.assertNotIn(term,self.text)
 def test_deadline_guard_signal(self):
  for term in ('CLOCK_MONOTONIC','seconds<15','now.tv_nsec>=deadline->tv_nsec','action.sa_handler==SIG_IGN',
               'imortal_runtime_guard_check()','imortal_runtime_guard_owner()'):
   self.assertIn(term,self.text)
 def test_header_requires_real_authority(self):
  text=(BASE/'broker_atomic_writer.h').read_text()
  for term in ('authoritative revocation ordering','not deployed','No cached success flags',
               'no retry/refund/rebinding','Reservation remains consumed'):
   self.assertIn(term,text)
 def test_monotonic_rollback_between_checks_denies(self):
  for term in ('last=started','now.tv_sec<last->tv_sec','now.tv_nsec<last->tv_nsec',
               '*last=now;return 1','timely(&started,&last,NULL)'):
   self.assertIn(term,self.text)
  self.assertEqual(self.text.count('timely(&started,&last,&deadline)'),2)
if __name__=='__main__':unittest.main()
