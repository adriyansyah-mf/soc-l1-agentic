"""L1 playbook resolution."""

from soc_agent.playbooks import resolve_l1_playbook


def test_brute_force_maps_playbook():
    pb = resolve_l1_playbook("ssh_bruteforce_attack")
    assert pb.slug == "brute-force-auth"
    assert "Brute-force" in pb.title


def test_generic_fallback():
    pb = resolve_l1_playbook("unknown_noise_xyz")
    assert pb.slug == "l1-generic"


def test_malware_keywords():
    pb = resolve_l1_playbook("ransomware_encryption")
    assert pb.slug == "malware-endpoint"
