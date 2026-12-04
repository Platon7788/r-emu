// What C++ has for threads.
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <future>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <vector>

static std::mutex mutex;
static std::condition_variable changed;
static std::atomic<int> total;

struct Noisy {
    int value = 3;
    ~Noisy() { total += value; }
};
static thread_local Noisy noisy;

static int one() {
    static int made = (std::this_thread::sleep_for(std::chrono::milliseconds(5)), total++, 4);
    return made;
}

int main() {
    std::vector<std::thread> threads;
    int count = 0;
    for (int i = 0; i < 4; i++)
        threads.emplace_back([&, i] {
            noisy.value = i;
            total += one();
            std::unique_lock<std::mutex> guard(mutex);
            changed.wait(guard, [&] { return count == i; });
            std::printf("thread %d\n", i);
            count++;
            changed.notify_all();
        });
    for (auto &thread : threads) thread.join();
    std::printf("total %d\n", total.load());

    auto answer = std::async(std::launch::async, [] { return 42; });
    std::printf("%d\n", answer.get());
    std::promise<int> promise;
    auto future = promise.get_future();
    std::thread breaks([&] {
        try {
            throw std::runtime_error("from a thread");
        } catch (...) {
            promise.set_exception(std::current_exception());
        }
    });
    try {
        future.get();
    } catch (const std::exception &error) {
        std::printf("%s\n", error.what());
    }
    breaks.join();
    std::unique_lock<std::mutex> guard(mutex);
    auto late = changed.wait_for(guard, std::chrono::milliseconds(10));
    std::printf("late %d\n", late == std::cv_status::timeout);
}
