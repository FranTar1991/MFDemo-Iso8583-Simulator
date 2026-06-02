# MFDemo ISO8583 Java Simulator

Simulador ISO8583 pequeño para la app demo.

## Qué hace

- Escucha TCP en `0.0.0.0:8001`.
- Recibe mensajes con framing `2 bytes length + 5 bytes TPDU + ISO8583 ASCII`.
- Copia el TPDU de entrada en la respuesta.
- Soporta venta `0200 -> 0210`.
- Aprueba ventas normales, por ejemplo `12.34`.
- Declina automáticamente la venta `99.99` con `RC=05`.
- Soporta prueba de conexión ISO `0800 -> 0810`.
- Acepta una prueba de conexión TCP simple: si el cliente abre y cierra socket, el simulador no falla.
- Decodifica Field `55` como TLV EMV en consola.
- Valida MAC de solicitud en Field `64` cuando está presente.
- Puede exigir MAC con `-DrequireMac=true`.
- Devuelve MAC de respuesta en Field `64` cuando la solicitud trae MAC válida.

## Compilar

```bash
./gradlew clean build
```

## Correr

```bash
java -cp build/libs/iso8583-java-simulator-1.0.jar com.franktardencilla.mfdemosimulator.Iso8583Simulator
```

Puerto diferente:

```bash
java -Dport=8002 -cp build/libs/iso8583-java-simulator-1.0.jar com.franktardencilla.mfdemosimulator.Iso8583Simulator
```

Forzar código de respuesta:

```bash
java -Drc=05 -cp build/libs/iso8583-java-simulator-1.0.jar com.franktardencilla.mfdemosimulator.Iso8583Simulator
```

Configurar llave MAC demo:

```bash
java -DmacKey=070F74F70469F0D9070F74F70469F0D9 -cp build/libs/iso8583-java-simulator-1.0.jar com.franktardencilla.mfdemosimulator.Iso8583Simulator
```

Exigir Field `64`:

```bash
java -DrequireMac=true -cp build/libs/iso8583-java-simulator-1.0.jar com.franktardencilla.mfdemosimulator.Iso8583Simulator
```
