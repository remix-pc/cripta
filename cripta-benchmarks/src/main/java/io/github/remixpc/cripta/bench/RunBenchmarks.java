package io.github.remixpc.cripta.bench;

/** {@code java -cp ... io.github.remixpc.cripta.bench.RunBenchmarks [regex]}: runs the benchmarks with JMH. */
public final class RunBenchmarks {
    private RunBenchmarks() {
    }

    public static void main(String[] args) throws Exception {
        org.openjdk.jmh.Main.main(args);
    }
}
