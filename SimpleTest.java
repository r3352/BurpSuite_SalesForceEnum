package burp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class SimpleTest implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Simple Test");
        api.logging().logToOutput("Simple Test Extension loaded!");
    }
}