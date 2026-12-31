/* SPDX-License-Identifier: GPL-2.0-only
 * The AML test_acpi_i2c.c reads, shaped like the touch devices of Intel laptop firmware. Rebuild the array with
 * `iasl test_acpi_i2c.asl` and the bytes after the 36-byte table header. */
DefinitionBlock ("", "SSDT", 2, "SHZTST", "I2CHID", 1)
{
    Scope (\_SB)
    {
        Device (PC00)
        {
            Name (_HID, EisaId ("PNP0A08"))
            Device (I2C0)
            {
                Name (_ADR, 0x00150000)
                Device (TPL0)
                {
                    Name (_HID, "ELAN2097")
                    Name (_CID, "PNP0C50")
                    Method (_CRS, 0, NotSerialized)
                    {
                        Name (SBFB, ResourceTemplate ()
                        {
                            I2cSerialBusV2 (0x0010, ControllerInitiated, 400000, AddressingMode7Bit,
                                "\\_SB.PC00.I2C0", 0, ResourceConsumer, , Exclusive)
                        })
                        Return (SBFB)
                    }
                }
                Device (SNSR)                                   /* not HID: ignored */
                {
                    Name (_HID, "BOSC0200")
                    Name (_CRS, ResourceTemplate ()
                    {
                        I2cSerialBusV2 (0x0018, ControllerInitiated, 400000, AddressingMode7Bit,
                            "\\_SB.PC00.I2C0", 0, ResourceConsumer, , Exclusive)
                    })
                }
            }
            Device (I2C1)
            {
                Name (_ADR, 0x00150001)
                Device (TPD0)
                {
                    Name (_HID, "SYNA3602")
                    Name (_CID, EisaId ("PNP0C50"))
                    Name (_CRS, ResourceTemplate ()
                    {
                        I2cSerialBusV2 (0x002C, ControllerInitiated, 400000, AddressingMode7Bit,
                            "\\_SB.PC00.I2C1", 0, ResourceConsumer, , Exclusive)
                        GpioInt (Level, ActiveLow, ExclusiveAndWake, PullDefault, 0, "\\_SB.GPI0") { 3 }
                    })
                }
                Device (TPDX)                                   /* address filled in by firmware code */
                {
                    Name (_HID, "XXXX0000")
                    Name (_CID, "PNP0C50")
                    Name (_CRS, ResourceTemplate ()
                    {
                        I2cSerialBusV2 (0x0000, ControllerInitiated, 400000, AddressingMode7Bit,
                            "\\_SB.PC00.I2C1", 0, ResourceConsumer, , Exclusive)
                    })
                }
            }
        }
    }
    Scope (\_SB.PC00)
    {
        Device (TCH2)                                           /* declared outside its controller's scope */
        {
            Name (_HID, "WCOM1234")
            Name (_CID, "PNP0C50")
            Name (_CRS, ResourceTemplate ()
            {
                I2cSerialBusV2 (0x000A, ControllerInitiated, 400000, AddressingMode7Bit,
                    "\\_SB.PC00.I2C2", 0, ResourceConsumer, , Exclusive)
            })
        }
    }
}
