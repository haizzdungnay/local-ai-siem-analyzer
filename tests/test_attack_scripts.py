import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "attacks" / "fim-trigger.sh"


@pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("bash") is None,
    reason="POSIX bash required (fim-trigger.sh targets Linux victim)",
)
def test_fim_marker_lives_long_enough_for_realtime_fim_to_see_add_and_modify(tmp_path):
    """SEC-07 (#65 L22): the marker was created, appended and deleted by the EXIT trap within
    milliseconds, so syscheckd found no file to baseline and Wazuh raised no 554/550 for it.

    Run the real script with `id`/`sleep` stubbed; each stubbed sleep records the marker state.
    """
    lab_dir = tmp_path / "wazuh-fim-lab"
    script = SCRIPT.read_text(encoding="utf-8").replace("/opt/wazuh-fim-lab", str(lab_dir))
    (tmp_path / "fim.sh").write_text(script, encoding="utf-8")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    marker = lab_dir / "controlled-marker.txt"
    log = tmp_path / "sleeps.log"
    (bin_dir / "id").write_text("#!/usr/bin/env bash\necho 0\n", encoding="utf-8")
    (bin_dir / "sleep").write_text(
        "#!/usr/bin/env bash\n"
        f'if [ -f "{marker}" ]; then state="$(wc -l < "{marker}" | tr -d " ")"; else state=absent; fi\n'
        f'echo "$1 $state" >> "{log}"\n',
        encoding="utf-8",
    )
    for stub in bin_dir.iterdir():
        stub.chmod(0o755)

    done = subprocess.run(["bash", str(tmp_path / "fim.sh")], capture_output=True, text=True, timeout=30,
                          env={**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}"})

    assert done.returncode == 0, done.stderr
    sleeps = [line.split() for line in log.read_text(encoding="utf-8").splitlines()] if log.exists() else []
    # 1st wait: file exists with only the baseline line (FIM records it -> 554 added);
    # 2nd wait: the appended line is present (-> 550 modified); cleanup afterwards (-> 553 deleted).
    assert [state for _seconds, state in sleeps] == ["1", "2"]
    assert all(int(seconds) >= 15 for seconds, _state in sleeps)
    assert not marker.exists()
    assert "553" in done.stdout and "554" in done.stdout and "550" in done.stdout
