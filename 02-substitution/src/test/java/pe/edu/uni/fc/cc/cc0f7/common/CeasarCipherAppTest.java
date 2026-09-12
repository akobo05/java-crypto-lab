package pe.edu.uni.fc.cc.cc0f7.common;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static pe.edu.uni.fc.cc.cc0f7.substitution.CeaserCipherApp.modulo;

public class CeasarCipherAppTest {
    @Test
    public void testModulo(){
        int a=-7;
        int n=3;
        assertEquals(2,modulo(a,n));
    }
}
