"""Built-in rules. Importing this package registers them."""

from .brute_force import BruteForce
from .credential_stuffing import CredentialStuffing
from .distributed_brute_force import DistributedBruteForce
from .impossible_travel import ImpossibleTravel
from .off_hours import OffHoursLogin

__all__ = [
    "BruteForce",
    "CredentialStuffing",
    "DistributedBruteForce",
    "ImpossibleTravel",
    "OffHoursLogin",
]
