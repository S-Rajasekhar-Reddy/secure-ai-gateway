"""Does the time grow with the size of the input, or with its square? Unlike a limit in seconds, that doesn't depend on the machine."""
import gc
import time

REPEATS = 3
MAX_GROWTH = 8   # for 4 times the input: linear code takes about 4 times as long, quadratic code 16 times
BACKSTOP_S = 5.0  # for the larger input, on any machine


def assert_linear(make, run, n: int):
    """Time run(make(n)) and run(make(4 * n)), the best of 3 each. A new input every time, because run() may change it.
    Returns the larger input's last result.

    Without the garbage collector, as timeit does it: it goes through everything the test process holds, more often for a larger input,
    so late in the test suite linear code took up to 12.6 times as long."""
    best, collecting = {}, gc.isenabled()
    try:
        for size in (n, 4 * n):
            times = []
            for _ in range(REPEATS):
                value = make(size)
                gc.collect()
                gc.disable()
                t = time.perf_counter()
                result = run(value)
                times.append(time.perf_counter() - t)
                if collecting:
                    gc.enable()
            best[size] = min(times)
    finally:
        if collecting:
            gc.enable()
    small, large = best[n], best[4 * n]
    print(f"{small * 1000:.1f} ms, 4 times the input {large * 1000:.1f} ms: {large / small:.1f} times as long")
    assert large < MAX_GROWTH * small, f"4 times the input took {large / small:.1f} times as long ({small:.3f} s, {large:.3f} s)"
    assert large < BACKSTOP_S
    return result
