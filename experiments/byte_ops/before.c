static int bounded(int x) {
    return byte_test(x > 100) ? 100 : x;
}

int score(int x) {
    return bounded(x) * 2;
}

int bucket(int x) {
    return bounded(x) / 10;
}

int parity(int x) {
    return byte_test(x % 2) ? 1 : 0;
}
