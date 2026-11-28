"""Measure two comparison functions with fixed, public test inputs."""
from hmac import compare_digest
from statistics import median
from time import perf_counter_ns

DEMO_PIN = "482617"

SAMPLES = 21
CALLS_PER_SAMPLE = 20_000


def early_exit(guess, pin):
    if len(guess) != len(pin):
        return False
    for digit, expected in zip(guess, pin):
        if digit != expected:
            return False
    return True


def patched(guess, pin):
    return compare_digest(guess, pin)


def time_batch(compare, guess):
    start = perf_counter_ns()
    for _ in range(CALLS_PER_SAMPLE):
        compare(guess, DEMO_PIN)
    return (perf_counter_ns() - start) / CALLS_PER_SAMPLE


def run_benchmark():
    cases = [
        ("First digit", "982617"),
        ("Middle digit", "489617"),
        ("Last digit", "482619"),
    ]
    checks = [(label, guess, compare) for label, guess in cases
              for compare in (early_exit, patched)]
    timings = {(label, compare): [] for label, _, compare in checks}

    for label, guess, compare in checks:
        assert not compare(guess, DEMO_PIN)
        assert compare(DEMO_PIN, DEMO_PIN)
        time_batch(compare, guess)  # Warm up before collecting samples.

    for sample in range(SAMPLES):
        # Rotate the order so each case runs at different points in the loop.
        offset = sample % len(checks)
        for label, guess, compare in checks[offset:] + checks[:offset]:
            timings[label, compare].append(time_batch(compare, guess))

    return [{"label": label, "guess": guess,
             "early": round(median(timings[label, early_exit]), 1),
             "patched": round(median(timings[label, patched]), 1)}
            for label, guess in cases]


if __name__ == "__main__":
    print("Median nanoseconds per comparison")
    for row in run_benchmark():
        print(row)

