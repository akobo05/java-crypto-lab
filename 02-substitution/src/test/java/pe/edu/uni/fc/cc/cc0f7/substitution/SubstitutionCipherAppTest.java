package pe.edu.uni.fc.cc.cc0f7.substitution;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static pe.edu.uni.fc.cc.cc0f7.substitution.SubstitutionCipherApp.indexOfCharMap;

/**
 * Clase de prueba para la funcionalidad incorporada en la clase SubstitutionCipherApp
 */
public class SubstitutionCipherAppTest {
    @Test
    public void testIndexOfCharMap() {
        char c = 'm';
        assertEquals(25, indexOfCharMap(c));
    }
}
