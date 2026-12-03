"""No provider calls: real encrypted credentials/HMAC and synthetic policy/broker."""
import base64
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import hmac
from urllib.parse import urlencode, quote
import unittest
import uuid
import test_kraken_permissions as fixtures
from imortal_custody.common import CustodyDenied, digest
from imortal_custody import kraken_execution as k

ORDER = 'OUF4EM-FRGI2-MQMWZD'

class KrakenExecutionTests(unittest.TestCase):
    def setUp(self):
        self.f = fixtures.KrakenPermissionTests(); self.f.setUp()
        self.now, self.allowed, self.calls = 1700000000, True, []
        self.parameters = {'pair':'XBTUSD','side':'buy','volume':'0.1','limit_price':'30000',
            'client_order_id':str(uuid.uuid4()),'deadline':'2023-11-14T22:13:40Z'}
        self.policy = {'pair':'XBTUSD','quantity_step':'0.0001','price_step':'0.1',
            'min_volume':'0.001','min_notional':'10','max_volume':'1','max_notional':'5000',
            'min_price':'29000','max_price':'31000','expires_at':self.now+60}
        self.request = {'venue_id':'kraken','action':'exchange.order','subject_digest':'a'*64}
        self.intent = {'expires_at':self.now+60,'parameters':self.parameters}
        self.permission_response = {'error':[],'result':{'permissions':['query-funds','modify-trades','close-trades','query-open-trades','query-closed-trades']}}
        self.response = {'error':[],'result':{'txid':[ORDER],'private':'never-return'}}
        outer = self
        class Registry:
            def execution_is_current(_, request, intent, now): return outer.allowed
            def execution_policy(_, request, intent): return deepcopy(outer.policy)
            def execution_policy_is_current(_, request, intent, policy, now): return policy == outer.policy
            def prepare_permission_egress(_, request, intent): return outer.bundle(outer.f.request, outer.f.payload)
            def prepare_execution_egress(_, request, intent): return outer.bundle(outer.egress_request(), outer.payload())
        class Broker:
            def execute(_, **bundle):
                outer.calls.append(deepcopy(bundle))
                if bundle['request']['route'] == outer.f.request['route']: return deepcopy(outer.permission_response)
                return deepcopy(outer.response)
        self.registry, self.broker = Registry(), Broker()
        self.handler = k.KrakenExecutionHandler(registry=self.registry, clock=lambda:self.now)

    def tearDown(self): self.f.tearDown()
    def payload(self):
        if self.request['action'] != 'exchange.order': return {'nonce':'1002','txid':self.parameters['order_id']}
        return {'nonce':'1002','pair':self.parameters['pair'],'type':self.parameters['side'],
            'ordertype':'limit','volume':self.parameters['volume'],'price':self.parameters['limit_price'],
            'cl_ord_id':self.parameters['client_order_id'],'timeinforce':'IOC','deadline':self.parameters['deadline']}
    def egress_request(self):
        a = self.request['action']
        return {**self.f.request,'route':k.ROUTES[a],'path':k.PATHS[a],'payload_digest':digest(self.payload())}
    def bundle(self, request, payload):
        return {'request':request,'payload':payload,'challenge':{},'root_receipt':{},'disclosure_receipt':{}}
    def execute(self):
        self.intent['parameters'] = self.parameters
        return self.handler.execute(self.request,self.intent,egress=self.broker,authorize=lambda:self.allowed)
    def existing_order(self, action):
        self.request['action'] = action
        self.parameters = {'order_id':ORDER}
        self.policy = {'order_id':ORDER,'symbol':'BTC/USD','expires_at':self.now+60}

    def test_order_requires_permission_query_then_exact_limit_ioc(self):
        self.assertEqual(self.execute(), {'id':ORDER})
        self.assertEqual(len(self.calls),2)
        self.assertEqual(self.calls[1]['payload']['timeinforce'],'IOC')
        self.assertEqual(set(self.calls[1]['payload']),set(self.payload()))

    def test_withdrawal_permission_blocks_order_before_execution(self):
        self.permission_response['result']['permissions'].append('withdraw-funds')
        with self.assertRaises(CustodyDenied): self.execute()
        self.assertEqual(len(self.calls),1)

    def test_price_quantity_steps_notional_and_expiry_reject_before_any_request(self):
        for patch in ({'volume':'0.10001'},{'limit_price':'30000.01'},{'volume':'1'},
                      {'limit_price':'32000'},{'deadline':'2023-11-14T22:13:21Z'},
                      {'volume':'NaN'},{'volume':'1e-1'},{'leverage':'2'}):
            original = deepcopy(self.parameters); self.parameters.update(patch)
            with self.assertRaises(CustodyDenied): self.execute()
            self.parameters = original
        self.assertEqual(self.calls,[])

    def test_registry_cannot_substitute_authorized_order_fields(self):
        original = self.registry.prepare_execution_egress
        def substitute(*args):
            result = original(*args);result['payload']['volume']='0.2'
            result['request']['payload_digest']=digest(result['payload']);return result
        self.registry.prepare_execution_egress = substitute
        with self.assertRaises(CustodyDenied): self.execute()
        self.assertEqual(len(self.calls),1)

    def test_permission_subject_substitution_prevents_all_requests(self):
        self.f.request['subject_digest']='b'*64
        with self.assertRaises(CustodyDenied): self.execute()
        self.assertEqual(self.calls,[])

    def test_single_owned_order_cancellation_is_not_batch_cancellation(self):
        self.existing_order('exchange.cancel');self.response={'error':[],'result':{'count':1}}
        self.assertEqual(self.execute(),{'id':ORDER})
        self.response['result']['count']=2
        with self.assertRaises(CustodyDenied):self.execute()
        self.parameters['order_id']=ORDER+','+ORDER
        self.calls=[]
        with self.assertRaises(CustodyDenied):self.execute()
        self.assertEqual(self.calls,[])

    def test_wrong_owner_order_policy_blocks_status(self):
        self.existing_order('exchange.status');self.policy['order_id']='OHYO67-6LP66-HMQ437'
        with self.assertRaises(CustodyDenied):self.execute()
        self.assertEqual(self.calls,[])

    def test_status_projects_only_owned_order_and_rejects_overfill(self):
        self.existing_order('exchange.status')
        self.response={'error':[],'result':{ORDER:{'status':'closed','vol':'0.1','vol_exec':'0.04','private':'hidden'}}}
        self.assertEqual(self.execute(),{'id':ORDER,'symbol':'BTC/USD','status':'closed','filled':0.04,'remaining':0.06})
        self.response['result'][ORDER]['vol_exec']='0.2'
        with self.assertRaises(CustodyDenied):self.execute()

    def test_error_or_ambiguous_order_result_never_retried(self):
        for response in ({'error':['denied'],'result':{}},{'error':[],'result':{'txid':[]}},
                         {'error':[],'result':{'txid':[ORDER,ORDER]}}):
            self.calls=[];self.response=response
            with self.assertRaisesRegex(CustodyDenied,'DO_NOT_RETRY'):self.execute()
            self.assertEqual(len(self.calls),2)

    def test_revocation_during_permission_query_blocks_submission(self):
        execute=self.broker.execute
        def revoke(**bundle):
            result=execute(**bundle);self.allowed=False;return result
        self.broker.execute=revoke
        with self.assertRaises(CustodyDenied):self.execute()
        self.assertEqual(len(self.calls),1)

    def test_exact_scoped_hmac_and_unapproved_route_never_unseals(self):
        outer=self
        class Registry:
            def is_current(_, request): return outer.allowed
            def binding_for_egress(_, request):return {'credential_scope':outer.f.scope,'payload':outer.payload()}
        credentials=k.KrakenExecutionCredentials(records=self.f.f.records,registry=Registry())
        request=self.egress_request();payload=self.payload()
        headers=credentials.headers_for(request,authorize=lambda:True)
        wire=urlencode(sorted(payload.items()),quote_via=quote)
        expected=base64.b64encode(hmac.new(self.f.secret,k.PATHS['exchange.order'].encode()+hashlib.sha256((payload['nonce']+wire).encode()).digest(),hashlib.sha512).digest()).decode()
        self.assertEqual(headers['api-sign'],expected)
        self.f.f.key_uses=0
        with self.assertRaises(CustodyDenied):credentials.headers_for({**request,'path':'/0/private/Withdraw'},authorize=lambda:True)
        self.assertEqual(self.f.f.key_uses,0)

    def test_execution_routes_are_separate_from_read_only_permission_assembly(self):
        routes=k.candidate_execution_routes(peer_ip='8.8.8.8',certificate_sha256='a'*64,policy_digest='b'*64)
        self.assertEqual(set(routes),set(k.ROUTES.values()))
        self.assertTrue(all(route.request_encoding=='form' for route in routes.values()))

    def test_market_policy_changed_during_permission_read_blocks_submission(self):
        execute = self.broker.execute
        def tighten(**bundle):
            result = execute(**bundle)
            self.policy['max_notional'] = '100'
            return result
        self.broker.execute = tighten
        with self.assertRaises(CustodyDenied): self.execute()
        self.assertEqual(len(self.calls), 1)
