package common.crypto;

import java.util.EnumMap;
import java.util.Map;
import java.util.Objects;

public final class KeyExchangeRegistry {
    private static final Map<KeyExchangeMethod, KeyExchangeStrategy> STRATEGIES = new EnumMap<>(KeyExchangeMethod.class);

    static {
        register(new DhKeyExchangeStrategy());
        register(new RsaKeyExchangeStrategy());
        register(new EcdhKeyExchangeStrategy());
        register(new MlKemKeyExchangeStrategy());
    }

    private KeyExchangeRegistry() { }

    private static void register(KeyExchangeStrategy strategy) {
        STRATEGIES.put(strategy.method(), strategy);
    }

    public static KeyExchangeStrategy get(KeyExchangeMethod method) {
        Objects.requireNonNull(method, "Anahtar değişim yöntemi gerekli.");
        KeyExchangeStrategy strategy = STRATEGIES.get(method);
        if (strategy == null) {
            throw new IllegalArgumentException("Desteklenmeyen anahtar değişim yöntemi: " + method);
        }
        return strategy;
    }
}