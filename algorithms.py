"""Searching and sorting written by hand, plus a benchmark.

linear_search   O(n)        checks the items one by one
binary_search   O(log n)    needs a sorted list, halves the range every step
selection_sort  O(n^2)      always n(n-1)/2 comparisons
merge_sort      O(n log n)  divide and conquer (recursive)
"""

import random
import time


class StepCounter:
    """Counts how many comparisons an algorithm makes."""

    def __init__(self):
        """Start counting from zero."""
        self.steps = 0

    def add(self):
        """Count one more comparison."""
        self.steps += 1


def linear_search(items, target, counter=None):
    """Return the index of target, or -1."""
    counter = counter or StepCounter()
    for index, item in enumerate(items):
        counter.add()
        if item == target:
            return index
    return -1


def binary_search(sorted_items, target, low=0, high=None, counter=None):
    """Recursive binary search in a SORTED list. Returns the index or -1."""
    counter = counter or StepCounter()
    if high is None:
        high = len(sorted_items) - 1
    if low > high:                                  # base case: not found
        return -1
    middle = (low + high) // 2
    counter.add()
    if sorted_items[middle] == target:              # base case: found
        return middle
    if sorted_items[middle] < target:               # search the right half
        return binary_search(sorted_items, target, middle + 1, high, counter)
    return binary_search(sorted_items, target, low, middle - 1, counter)


def selection_sort(items, key=lambda item: item, counter=None):
    """Return a new sorted list (slow, used for comparison)."""
    counter = counter or StepCounter()
    result = list(items)
    for i in range(len(result) - 1):
        smallest = i
        for j in range(i + 1, len(result)):
            counter.add()
            if key(result[j]) < key(result[smallest]):
                smallest = j
        result[i], result[smallest] = result[smallest], result[i]
    return result


def merge_sort(items, key=lambda item: item, counter=None):
    """Return a new sorted list using recursive merge sort.
    key tells it what to compare, e.g. key=lambda event: event.timestamp."""
    counter = counter or StepCounter()
    if len(items) <= 1:                             # base case: already sorted
        return list(items)
    middle = len(items) // 2
    left = merge_sort(items[:middle], key, counter)
    right = merge_sort(items[middle:], key, counter)
    return merge(left, right, key, counter)


def merge(left, right, key=lambda item: item, counter=None):
    """Merge two sorted lists into one sorted list."""
    counter = counter or StepCounter()
    result, i, j = [], 0, 0
    while i < len(left) and j < len(right):
        counter.add()
        if key(left[i]) <= key(right[j]):           # "<=" keeps equal items in order
            result.append(left[i])
            i += 1
        else:
            result.append(right[j])
            j += 1
    return result + left[i:] + right[j:]            # one of the two is empty


def top_n(counts, n):
    """The n (key, count) pairs with the biggest counts, ties alphabetically."""
    if n < 0:
        raise ValueError("n cannot be negative")
    return merge_sort(list(counts.items()), key=lambda pair: (-pair[1], str(pair[0])))[:n]


def measure_time(sort_function, data):
    """Seconds that sort_function(data) takes."""
    start = time.perf_counter()
    sort_function(data)
    return time.perf_counter() - start


def run_benchmark(sizes=(100, 250, 500, 1000, 2000), searches=200):
    """Measure the algorithms on random lists of growing size."""
    if len(sizes) == 0 or min(sizes) <= 0:
        raise ValueError("sizes must be positive numbers")
    rng = random.Random(42)                         # fixed seed -> same results every run
    results = {"sizes": [], "linear_steps": [], "binary_steps": [],
               "selection_time": [], "merge_time": [], "builtin_time": []}
    for size in sizes:
        data = rng.sample(range(10 * size), size)
        sorted_data = sorted(data)
        linear, binary = StepCounter(), StepCounter()
        for _ in range(searches):
            target = rng.randrange(10 * size)
            linear_search(data, target, linear)
            binary_search(sorted_data, target, counter=binary)
        results["sizes"].append(size)
        results["linear_steps"].append(linear.steps / searches)
        results["binary_steps"].append(binary.steps / searches)
        results["selection_time"].append(measure_time(selection_sort, data))
        results["merge_time"].append(measure_time(merge_sort, data))
        results["builtin_time"].append(measure_time(sorted, data))
    return results


def benchmark_table(results):
    """The benchmark results as a text table."""
    lines = ["      n | linear search | binary search | selection sort | merge sort | sorted()",
             "  " + "-" * 82]
    for i, size in enumerate(results["sizes"]):
        lines.append(f"  {size:>5} | {results['linear_steps'][i]:>9.1f} st. |"
                     f" {results['binary_steps'][i]:>9.1f} st. |"
                     f" {results['selection_time'][i]:>12.4f} s |"
                     f" {results['merge_time'][i]:>8.4f} s |"
                     f" {results['builtin_time'][i]:.5f} s")
    return "\n".join(lines)
