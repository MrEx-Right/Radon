// C++ target: exceptions, std::string, virtual dispatch. Crashes for "C++".
#include <cstdlib>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>

struct Base {
    virtual ~Base() {}
    virtual int run(const std::string &s) const = 0;
};
struct Check : Base {
    int run(const std::string &s) const override {
        if (s.size() < 3)
            throw std::runtime_error("short");
        if (s[0] == 'C' && s[1] == '+' && s[2] == '+')
            std::abort();
        return (int)s.size();
    }
};

int main() {
    std::string in((std::istreambuf_iterator<char>(std::cin)), std::istreambuf_iterator<char>());
    Check c;
    const Base &b = c;
    try {
        return b.run(in) > 100;
    } catch (const std::exception &) {
        return 0;
    }
}
