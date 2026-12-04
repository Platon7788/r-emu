// What the C++ library does.
#include <algorithm>
#include <chrono>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <numeric>
#include <random>
#include <regex>
#include <sstream>
#include <string>
#include <typeinfo>
#include <unordered_map>
#include <vector>

struct Shape {
    virtual ~Shape() { std::cout << "gone "; }
    virtual double area() const = 0;
};

struct Circle : Shape {
    double radius;
    explicit Circle(double r) : radius(r) {}
    double area() const override { return 3.0 * radius * radius; }
};

struct Square : Shape {
    double side;
    explicit Square(double s) : side(s) {}
    double area() const override { return side * side; }
};

static std::string global = std::string(40, 'g');

int main() {
    std::cout << global << "\n" << std::setw(8) << std::setfill('*') << 42 << std::hex << " " << 255
              << std::dec << " " << std::fixed << std::setprecision(3) << 2.0 / 3 << "\n";

    std::vector<int> numbers(50);
    std::iota(numbers.begin(), numbers.end(), -20);
    std::mt19937 random(5);
    std::shuffle(numbers.begin(), numbers.end(), random);
    std::sort(numbers.begin(), numbers.end(), std::greater<int>());
    std::cout << numbers.front() << " " << numbers.back() << " "
              << std::accumulate(numbers.begin(), numbers.end(), 0) << " " << random() << "\n";

    std::map<std::string, int> counts;
    std::unordered_map<std::string, int> hashed;
    std::istringstream words("the cat and the dog and the bird");
    for (std::string word; words >> word; hashed[word]++) counts[word]++;
    for (const auto &entry : counts) std::cout << entry.first << "=" << entry.second << " ";
    std::cout << hashed.size() << "\n";

    {
        std::vector<std::unique_ptr<Shape>> shapes;
        shapes.push_back(std::make_unique<Circle>(2));
        shapes.push_back(std::make_unique<Square>(3));
        for (const auto &shape : shapes)
            std::cout << typeid(*shape).name() << " " << shape->area() << " "
                      << (dynamic_cast<Circle *>(shape.get()) != nullptr) << "\n";
        std::shared_ptr<Shape> shared = std::move(shapes[0]);
        std::weak_ptr<Shape> weak = shared;
        std::cout << weak.use_count() << " ";
    }
    std::cout << "\n";

    std::smatch found;
    std::string text = "order 66, total 12.50";
    if (std::regex_search(text, found, std::regex(R"((\d+)\.(\d+))")))
        std::cout << found[1] << "|" << found[2] << "\n";

    std::once_flag once;
    for (int i = 0; i < 2; i++) std::call_once(once, [] { std::cout << "once\n"; });
    std::mutex mutex;
    {
        std::lock_guard<std::mutex> lock(mutex);
        std::cout << "locked\n";
    }
    auto start = std::chrono::steady_clock::now();
    std::cout << (std::chrono::steady_clock::now() >= start) << "\n";

    {
        std::ofstream file("out.txt");
        file << "first\nsecond " << 2.5 << "\n";
    }
    std::ifstream file("out.txt");
    for (std::string line; std::getline(file, line);) std::cout << "[" << line << "]";
    std::cout << "\n";

    try {
        std::cout << std::stoi("12") + std::vector<int>(3).at(5);
    } catch (const std::out_of_range &error) {
        std::cout << error.what() << "\n";
    }
    try {
        std::stoi("x");
    } catch (const std::exception &error) {
        std::cout << typeid(error).name() << " " << error.what() << "\n";
    }
    std::wcout << L"wide " << std::wstring(3, L'w') << std::endl;
    std::cerr << "error text\n";
    return static_cast<int>(global.size());
}
