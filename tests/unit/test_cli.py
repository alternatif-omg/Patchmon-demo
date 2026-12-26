from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from patchmon.cli import main


class TestCliConfigFlag(unittest.TestCase):
    def test_subcommands_accept_trailing_config_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = (Path(tmp) / "test.db").as_posix()
            cfg_path = Path(tmp) / "config.yaml"
            cfg_path.write_text(
                f"database:\n  path: {db_path}\n",
                encoding="utf-8",
            )

            rc = main(["db-init", "--config", str(cfg_path)])
            self.assertEqual(rc, 0)
            self.assertTrue(Path(db_path).exists())

            rc_exists = main(["user-exists", "--username", "admin", "--config", str(cfg_path)])
            self.assertEqual(rc_exists, 1)

            rc_create = main(
                ["create-user", "--username", "admin", "--password", "Secret123!", "--config", str(cfg_path)]
            )
            self.assertEqual(rc_create, 0)

            rc_status = main(["status", "--config", str(cfg_path)])
            self.assertEqual(rc_status, 0)

            rc_enr = main(["hub-create-enrollment", "--env", "staging", "--config", str(cfg_path)])
            self.assertEqual(rc_enr, 0)

    def test_docker_launcher_autopicks_free_web_and_ingest_ports(self) -> None:
        import socket
        from unittest.mock import patch
        from patchmon import cli

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_web, socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_ing:
            s_web.bind(("127.0.0.1", 0))
            s_ing.bind(("127.0.0.1", 0))
            busy_web = s_web.getsockname()[1]
            busy_ing = s_ing.getsockname()[1]
            captured: list[list[str]] = []

            def fake_run(cmd: list[str], **kwargs):
                captured.append(cmd)
                class R:
                    returncode = 0
                    stdout = ""
                    stderr = ""
                return R()

            with patch("patchmon.cli.shutil.which", return_value="docker"), \
                 patch("patchmon.cli.subprocess.run", side_effect=fake_run), \
                 patch("patchmon.cli.pick_free_port", return_value=28081) as mock_pick:
                rc = cli._run_docker_launcher("hub", "ghcr.io/alternatif-omg/patchmon-demo:0.7.3")
                self.assertEqual(rc, 0)
                run_cmd = next(c for c in captured if len(c) > 2 and c[1] == "run")
                self.assertNotIn(f"127.0.0.1:{busy_web}:8080", run_cmd)
                self.assertNotIn(f"{busy_ing}:8443", run_cmd)
                self.assertTrue(any(p.startswith("127.0.0.1:") and p.endswith(":8080") for p in run_cmd))
                self.assertTrue(any(p.endswith(":8443") for p in run_cmd))
                mock_pick.assert_called()


if __name__ == "__main__":
    unittest.main()
