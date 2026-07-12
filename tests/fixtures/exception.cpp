#include <iostream>
#include <stdexcept>

static void throw_exception() {
    throw std::runtime_error("expected");
}

int main() {
    try {
        throw_exception();
    } catch (const std::exception &) {
        std::cout << "CAUGHT\n";
        return 0;
    }
    return 1;
}
