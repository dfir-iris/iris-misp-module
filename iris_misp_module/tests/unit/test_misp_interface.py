import logging
import sys
from types import SimpleNamespace
from unittest import TestCase, mock


class TestMispInterface(TestCase):
    def test_enrichment_preserves_indicator(self):
        # These services are supplied by the IRIS host at runtime.
        host_modules = {
            name: mock.Mock() for name in (
                'app.datamgmt.iris_engine.evidence_storage',
                'app.datamgmt.manage.manage_attribute_db',
                'app.datamgmt.manage.manage_srv_settings_db',
                'app.iris_engine.module_handler.module_handler',
            )
        }
        with mock.patch.dict(sys.modules, host_modules):
            from iris_misp_module.IrisMISPInterface import IrisMISPInterface
            from iris_misp_module.misp_handler import misp_handler

        interface = IrisMISPInterface.__new__(IrisMISPInterface)
        interface.log = logging.getLogger(__name__)
        interface._dict_conf = {
            'misp_config': '{}',
            'misp_report_as_attribute': True,
            'misp_ip_report_template': 'IP report',
            'misp_hash_report_template': 'Hash report',
        }
        digest = 'a' * 40
        for type_name, value, method, lookup, report in (
                ('ip-dst|port', '192.0.2.5|443', 'search_ip', '192.0.2.5', 'IP report'),
                ('ip-src|port', '2001:db8::1|53', 'search_ip', '2001:db8::1', 'IP report'),
                ('filename|sha1', 'example.txt|' + digest, 'search_hash', digest, 'Hash report'),
                ('ip-dst', '192.0.2.8', 'search_ip', '192.0.2.8', 'IP report'),
                ('sha1', digest, 'search_hash', digest, 'Hash report')):
            with self.subTest(type_name=type_name), mock.patch.object(misp_handler, 'MISPClient') as client, \
                    mock.patch.object(misp_handler, 'add_tab_attribute_field') as save_report:
                indicator = SimpleNamespace(ioc_type=SimpleNamespace(type_name=type_name),
                                            ioc_value=value, ioc_tags='fixture')
                search = getattr(client.return_value, method)
                search.return_value = [{'result': True}]
                status = interface._handle_ioc([indicator])

                self.assertTrue(status.is_success())
                search.assert_called_once_with(lookup)
                self.assertEqual(indicator.ioc_value, value)
                self.assertIn('misp:hit', indicator.ioc_tags)
                save_report.assert_called_once_with(indicator, tab_name='MISP Report',
                                                    field_name='HTML report', field_type='html',
                                                    field_value=report)
