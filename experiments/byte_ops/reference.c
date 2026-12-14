int score(int x) {
    return byte_test(x >= 100) ? 200 : x + x;
}

int bucket(int x) {
    return byte_test(x >= 100) ? 10 : x / 10;
}

int parity(int x) {
    return byte_test(x & 1) ? 1 : 0;
}
